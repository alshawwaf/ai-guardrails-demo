"""What apply and rollback leave behind when they meet each other, another session, another
address of the same server, or a failure half way."""

from __future__ import annotations

import datetime as _dt
import os
import subprocess
import sys
from pathlib import Path

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from test_plan import (HOST, LAYER, apply_ok, connect, demo_plan, https_plan,  # noqa: E402, F401
                       opts, pki, runlog, state)

from aiguard.errors import ConnectError, MgmtApiError, PlanError  # noqa: E402
from aiguard.mgmt import MgmtClient  # noqa: E402
from aiguard.plan import apply_plan, rollback  # noqa: E402
from aiguard.state import State, moderation_in_place, open_and_recent, shown_status  # noqa: E402


def second_client(srv, pki_, runlog_, server="127.0.0.1"):
    client = MgmtClient(server, srv.port, ca_file=pki_.ca_pem_path, timeout=5, log=runlog_)
    client.task_poll = 0.01
    client.login(api_key="fake-second-admin-key")
    return client


def apply_(client, plan, runlog_, state_, **kw):
    return apply_plan(client, plan, approved_plan_id=plan.plan_id, log=runlog_, state=state_, **kw)


def add_scenario(srv, name):
    srv.scenarios = set(srv.scenarios) | {name}


def drop_scenario(srv, name):
    srv.scenarios = set(srv.scenarios) - {name}


def rules(srv, layer=LAYER):
    return srv.state.rulebases[layer]


# --------------------------------------------------------------------------- one run at a time


@pytest.mark.parametrize("during", ["publish", "install_policy"])
def test_a_rollback_during_the_apply_is_refused(connect, pki, runlog, state, monkeypatch, during):
    srv, client = connect()
    other = second_client(srv, pki, runlog)
    seen = []
    real = getattr(client, during)

    def while_it_runs(*args, **kw):
        rid = state.list_rollbacks()[0]["id"]
        with pytest.raises(PlanError) as ei:
            rollback(other, rid, log=runlog, state=state)
        seen.append(ei.value)
        return real(*args, **kw)

    monkeypatch.setattr(client, during, while_it_runs)
    result = apply_ok(client, demo_plan(client, runlog), runlog, state, used_by="the command line")
    assert [e.code for e in seen] == ["plan.rollback_in_use"]
    assert "started by the command line" in seen[0].why and "apply" in seen[0].why
    point = state.get_rollback(result.rollback_id)
    assert point["status"] == "installed" and state.user_of(point) is None
    undone = rollback(other, result.rollback_id, log=runlog, state=state)
    assert undone.complete and srv.find("host", HOST) is None


def test_two_rollbacks_of_one_point_do_not_run_together(connect, pki, runlog, state, monkeypatch):
    srv, client = connect()
    rid = apply_ok(client, demo_plan(client, runlog), runlog, state).rollback_id
    other = second_client(srv, pki, runlog)
    real = client.publish

    def publish(**kw):
        with pytest.raises(PlanError, match="in use"):
            rollback(other, rid, log=runlog, state=state)
        return real(**kw)

    monkeypatch.setattr(client, "publish", publish)
    assert rollback(client, rid, log=runlog, state=state).complete


def test_another_process_holds_a_point_until_it_ends(state):
    rid = state.add_rollback({"server": "192.0.2.1", "objects": []})
    code = ("import sys; from aiguard.state import State\n"
            "print(State(sys.argv[1]).hold(sys.argv[2], {'doing': 'apply', 'by': 'x'}), flush=True)\n"
            "sys.stdin.read()")
    proc = subprocess.Popen([sys.executable, "-c", code, str(state.path), rid], text=True,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            cwd=str(Path(__file__).resolve().parents[2]))
    try:
        assert proc.stdout.readline().strip() == "True"
        assert not state.hold(rid, {"doing": "rollback", "by": ""})
        assert state.user_of(state.get_rollback(rid))["by"] == "x"
    finally:
        proc.kill()         # no release: as after a crash
        proc.communicate()
    assert state.user_of(state.get_rollback(rid)) is None
    assert state.hold(rid, {"doing": "rollback", "by": ""})
    state.release(rid)
    assert not list(state.path.parent.glob("*.%s.lock" % rid))


# --------------------------------------------------------------------------- an unsettled publish


def _lose_the_connection_during_publish(client, monkeypatch):
    real = client.wait_task

    def wait(task_id, **kw):
        if kw.get("what") == "publish":
            raise ConnectError("Connection to the management server was lost")
        return real(task_id, **kw)

    monkeypatch.setattr(client, "wait_task", wait)
    return lambda: monkeypatch.setattr(client, "wait_task", real)


def test_no_rollback_while_the_server_still_publishes(connect, runlog, state, monkeypatch):
    srv, client = connect(task_polls=3)
    reconnect = _lose_the_connection_during_publish(client, monkeypatch)
    result = apply_(client, demo_plan(client, runlog), runlog, state)
    reconnect()
    assert state.get_rollback(result.rollback_id)["status"] == "publish-unknown"
    with pytest.raises(PlanError) as ei:
        rollback(client, result.rollback_id, log=runlog, state=state)
    assert ei.value.code == "plan.publish_running"
    srv.finish_tasks()
    assert srv.find("host", HOST)
    assert rollback(client, result.rollback_id, log=runlog, state=state).complete
    assert srv.find("host", HOST) is None


def test_missing_objects_of_an_unsettled_publish_are_not_called_rolled_back(
        connect, runlog, state, monkeypatch):
    srv, client = connect()
    reconnect = _lose_the_connection_during_publish(client, monkeypatch)
    rid = apply_(client, demo_plan(client, runlog), runlog, state).rollback_id
    reconnect()
    srv.state.tasks.clear()             # the server no longer knows the task ...
    srv.reset_calls()
    result = rollback(client, rid, log=runlog, state=state)     # ... nor the objects, yet
    assert not result.ok and result.error.code == "plan.publish_unknown"
    assert "install-policy" not in srv.call_names()
    assert state.get_rollback(rid)["status"] == "publish-unknown"
    monkeypatch.setattr("aiguard.planning.undo._PUBLISH_ENDS_AFTER", _dt.timedelta(0))
    assert rollback(client, rid, log=runlog, state=state).complete


def test_a_run_that_was_killed_leaves_an_open_point(connect, runlog, state, monkeypatch):
    srv, client = connect()

    class Killed(BaseException):
        pass

    def publish(**kw):
        raise Killed()

    monkeypatch.setattr(client, "publish", publish)
    monkeypatch.setattr("aiguard.planning.apply._ApplyRun._not_published",
                        lambda self, exc: (_ for _ in ()).throw(exc))
    with pytest.raises(Killed):
        apply_(client, demo_plan(client, runlog), runlog, state)
    point = state.list_rollbacks()[0]
    assert point["status"] == "publishing" and shown_status(point, in_use=False) == "publish-unknown"


def test_a_plan_without_a_publish_does_not_stay_recorded(connect, runlog, state):
    srv, client = connect()
    apply_ok(client, demo_plan(client, runlog), runlog, state)
    again = demo_plan(client, runlog, install=False)
    for step in again.steps:
        if step.kind == "add":
            step.action, step.command = "none", None
    from aiguard.plan import compute_plan_id
    again.plan_id = compute_plan_id(again)
    result = apply_ok(client, again, runlog, state)
    assert not result.published
    assert state.get_rollback(result.rollback_id)["status"] == "published"


# --------------------------------------------------------------------------- scripts


def test_a_failed_script_keeps_its_undo_and_says_what_is_set(connect, runlog, state):
    srv, client = connect(scenario="script_fails")
    result = apply_ok(client, demo_plan(client, runlog, moderation=True), runlog, state)
    notice = result.notices[0]
    assert "ipv4 on, ipv6 off" in notice["what"]
    assert "Run One Time Script" not in str(notice)        # it was allowed to run
    assert result.moderation_enabled is None
    point = state.get_rollback(result.rollback_id)
    assert moderation_in_place(point)
    assert point["objects"][-1]["uncertain"] and not point["objects"][-1].get("pending")
    drop_scenario(srv, "script_fails")
    assert rollback(client, result.rollback_id, log=runlog, state=state).complete
    assert srv.state.moderation["HQ-GW"] is False and not srv.state.moderation_ipv6.get("HQ-GW")


def test_a_script_that_ran_on_one_member_keeps_its_undo(connect, runlog, state):
    srv, client = connect(with_cluster=True, scenario="script_partial")
    plan = demo_plan(client, runlog, gateway="LAB-CL", client_ip="10.2.2.50", moderation=True)
    result = apply_ok(client, plan, runlog, state)
    assert "some cluster members only" in result.notices[0]["what"]
    drop_scenario(srv, "script_partial")
    assert rollback(client, result.rollback_id, log=runlog, state=state).complete
    assert not any(srv.state.moderation.values())


def test_a_script_that_changed_nothing_leaves_nothing_to_undo(connect, runlog, state, monkeypatch):
    srv, client = connect(scenario="script_fails")
    monkeypatch.setattr(srv, "_set_moderation", lambda *a, **kw: None)
    result = apply_ok(client, demo_plan(client, runlog, moderation=True), runlog, state)
    assert "Content moderation is now off" in result.notices[0]["what"]
    assert result.moderation_enabled is False
    assert not moderation_in_place(state.get_rollback(result.rollback_id))


def test_permission_words_in_the_output_of_a_script_are_not_a_missing_right(connect, runlog, state):
    srv, client = connect(scenario="script_fails")
    srv.script_error = "confp_cli: permission denied"
    result = apply_ok(client, demo_plan(client, runlog, moderation=True), runlog, state)
    assert "Run One Time Script" not in str(result.notices[0])
    assert result.to_dict()["steps"][-1]["status"] == "failed"


def test_a_failed_undo_script_says_moderation_may_be_on(connect, runlog, state):
    srv, client = connect()
    rid = apply_ok(client, demo_plan(client, runlog, moderation=True), runlog, state).rollback_id
    add_scenario(srv, "script_fails")
    result = rollback(client, rid, log=runlog, state=state)
    assert "ipv4 off, ipv6 on" in result.error.what
    drop_scenario(srv, "script_fails")
    assert rollback(client, rid, log=runlog, state=state).complete


def test_fix_steps_by_hand_are_one_command(connect, runlog, state):
    _srv, client = connect(scenario="script_denied")
    result = apply_ok(client, demo_plan(client, runlog, moderation=True), runlog, state)
    fix = result.notices[0]["fix"]
    assert not any(step.rstrip().endswith("by hand:") for step in fix)
    assert any("ipv4" in step and " && " in step and "ipv6" in step for step in fix)
    assert any("build a new plan" in str(getattr(step, "web", "")) for step in fix)


# --------------------------------------------------------------------------- rules


def _move_down(srv, kind, name, layer):
    order = rules(srv, layer)
    order.remove(name)
    order.append(name)
    srv.find(kind, name)["enabled"] = False


def test_an_update_puts_the_threat_rule_back_on_top(connect, runlog, state):
    srv, client = connect()
    client.call("add-threat-rule", {"layer": LAYER, "position": "top", "name": "Own rule"})
    client.publish()
    plan = demo_plan(client, runlog)
    apply_ok(client, plan, runlog, state)
    name = plan.step("rule").payload["name"]
    _move_down(srv, "threat-rule", name, LAYER)
    plan = demo_plan(client, runlog)
    changes = {c["setting"]: (c["before"], c["after"]) for c in plan.step("rule").changes}
    assert changes["enabled"] == (False, True) and changes["new-position"][1] == "top"
    assert changes["new-position"][0] not in (None, "top")
    apply_ok(client, plan, runlog, state)
    assert rules(srv)[0] == name and srv.find("threat-rule", name)["enabled"] is True
    again = demo_plan(client, runlog)
    assert not {"enabled", "new-position"} & {c["setting"] for c in again.step("rule").changes}


def test_an_update_puts_the_https_rule_back_on_top(connect, runlog, state):
    srv, client = connect()
    layer = https_plan(client, runlog, add_https_rule=True).step("https_rule").payload["layer"]
    client.call("add-https-rule", {"layer": layer, "position": "top", "name": "Own rule"})
    client.publish()
    plan = https_plan(client, runlog, add_https_rule=True)
    apply_ok(client, plan, runlog, state)
    payload = plan.step("https_rule").payload
    _move_down(srv, "https-rule", payload["name"], payload["layer"])
    apply_ok(client, https_plan(client, runlog, add_https_rule=True), runlog, state)
    assert rules(srv, payload["layer"])[0] == payload["name"]
    assert srv.find("https-rule", payload["name"])["enabled"] is True


# --------------------------------------------------------------------------- a discard that failed


def test_a_change_without_an_answer_is_named_when_the_discard_failed(connect, runlog, state,
                                                                     monkeypatch):
    _srv, client = connect()
    plan = demo_plan(client, runlog)
    real = client.call

    def call(command, payload=None, **kw):
        if command == "add-host":
            raise ConnectError("Connection to the management server was lost")
        return real(command, payload, **kw)

    monkeypatch.setattr(client, "call", call)
    monkeypatch.setattr(client, "discard", lambda: False)
    error = apply_(client, plan, runlog, state).error
    assert "Nothing was changed" not in error.state
    assert HOST in error.state and "could not discard" in error.state


def test_the_same_holds_for_a_rollback(connect, runlog, state, monkeypatch):
    _srv, client = connect()
    rid = apply_ok(client, demo_plan(client, runlog), runlog, state).rollback_id
    real = client.call

    def call(command, payload=None, **kw):
        if command == "delete-threat-rule":
            raise ConnectError("Connection to the management server was lost")
        return real(command, payload, **kw)

    monkeypatch.setattr(client, "call", call)
    monkeypatch.setattr(client, "discard", lambda: False)
    error = rollback(client, rid, log=runlog, state=state).error
    assert "Nothing was changed" not in error.state and "could not discard" in error.state


def test_a_script_undone_before_the_failure_is_said_and_not_run_again(connect, runlog, state):
    srv, client = connect()
    rid = apply_ok(client, demo_plan(client, runlog, moderation=True), runlog, state).rollback_id
    add_scenario(srv, "publish_fails")
    error = rollback(client, rid, log=runlog, state=state).error
    assert error.state.startswith("Content moderation was set back on the gateway.")
    assert "Nothing was changed" not in error.state and "undo-" not in error.state
    assert "moderation" not in [o["step"] for o in state.get_rollback(rid)["objects"]]
    drop_scenario(srv, "publish_fails")
    srv.reset_calls()
    assert rollback(client, rid, log=runlog, state=state).complete
    assert "run-script" not in srv.call_names()


# --------------------------------------------------------------------------- what is left


def test_an_incomplete_rollback_says_what_is_left(connect, runlog, state):
    srv, client = connect()
    rid = apply_ok(client, demo_plan(client, runlog, moderation=True), runlog, state).rollback_id
    https = https_plan(client, runlog, add_https_rule=True)    # its rule uses the host, too
    apply_ok(client, https, runlog, state)
    add_scenario(srv, "script_denied")
    result = rollback(client, rid, install=False, log=runlog, state=state)
    point = state.get_rollback(rid)
    assert point["status"] == "rollback-incomplete" and point["install_pending"] is True
    assert sorted(o["step"] for o in point["objects"]) == ["client_host", "moderation"]
    assert "still in place: %s" % HOST in result.error.state
    assert "policy was not installed" in result.error.state
    assert "Only this gateway setting" not in result.error.state
    assert any("was not installed" in w for w in result.warnings)


def test_the_message_names_objects_and_not_step_ids(connect, runlog, state):
    srv, client = connect()
    rid = apply_ok(client, demo_plan(client, runlog), runlog, state).rollback_id
    other = demo_plan(client, runlog)
    client.call("delete-threat-rule", {"layer": LAYER, "name": other.step("rule").payload["name"]})
    client.publish()
    message = rollback(client, rid, log=runlog, state=state).message
    assert "Already gone: threat rule" in message and "undo-" not in message


def test_an_install_also_finishes_earlier_published_points(connect, runlog, state):
    srv, client = connect()
    first = apply_ok(client, demo_plan(client, runlog, install=False), runlog, state).rollback_id
    state.mark_rollback(first, install_error="It failed", install_status={"access": "not installed"})
    assert state.get_rollback(first)["status"] == "published"
    apply_ok(client, demo_plan(client, runlog), runlog, state)
    point = state.get_rollback(first)
    assert point["status"] == "installed" and point["installed_at"]
    assert "install_error" not in point and "install_status" not in point


def test_an_install_does_not_cover_what_was_published_after_it_started(state):
    rid = state.add_rollback({"server": "192.0.2.1", "gateway": "GW", "package": "Std",
                              "install": {"threat_prevention": True}, "objects": [{"step": "x"}]})
    state.mark_rollback(rid, status="published", published_at="2030-01-01T10:00:05Z")
    install = dict(server="192.0.2.1", domain=None, gateway="GW", package="Std", access=False,
                   threat_prevention=True)
    assert state.settle_installs(started="2030-01-01T10:00:04Z", **install) == []
    assert state.settle_installs(started="2030-01-01T10:00:06Z", **install) == [rid]


# --------------------------------------------------------------------------- where a point belongs


def test_a_point_is_found_under_another_address_of_the_server(connect, pki, runlog, state):
    srv, client = connect()
    rid = apply_ok(client, demo_plan(client, runlog), runlog, state).rollback_id
    other = second_client(srv, pki, runlog, server="localhost")
    assert rollback(other, rid, log=runlog, state=state).complete


def test_another_server_is_still_refused(connect, runlog, state):
    _srv, client = connect()
    rid = state.add_rollback({"server": "192.0.2.9", "gateway_uid": "someone-else", "objects": [],
                              "gateway": "HQ-GW", "package": "Standard"})
    with pytest.raises(PlanError) as ei:
        rollback(client, rid, log=runlog, state=state)
    assert ei.value.what.endswith("another management server") and "192.0.2.9" in ei.value.why


def test_a_point_of_another_domain_says_so(connect, runlog, state):
    _srv, client = connect()
    rid = state.add_rollback({"server": client.server, "domain": "Lab-B", "objects": []})
    with pytest.raises(PlanError) as ei:
        rollback(client, rid, log=runlog, state=state)
    assert ei.value.what.endswith("belongs to another domain") and "Lab-B" in ei.value.fix[0]


def test_every_open_point_is_listed():
    points = [{"id": "a", "status": "installed"}] + [
        {"id": str(n), "status": "rolled-back"} for n in range(12)]
    shown, hidden = open_and_recent(points, 10)
    assert [p["id"] for p in shown] == ["a"] + [str(n) for n in range(2, 12)] and hidden == 2


def test_a_refused_script_is_a_missing_right():
    from aiguard.planning.failures import _is_permission_error

    refused = MgmtApiError("run-script failed", code="mgmt.api_error", api_code="generic_error",
                           server_said="You do not have permission to run scripts")
    assert _is_permission_error(refused)


def test_state_survives_a_file_that_is_open_elsewhere(tmp_path, monkeypatch):
    real, tries = os.replace, []

    def busy(source, target):
        tries.append(target)
        if len(tries) < 3:
            raise PermissionError(13, "in use")
        real(source, target)

    monkeypatch.setattr(os, "replace", busy)
    state = State(tmp_path / "state.json")
    state.set_last(gateway="GW")
    assert state.last()["gateway"] == "GW" and len(tries) == 3
