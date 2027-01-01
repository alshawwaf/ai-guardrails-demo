"""Preflight, key, plan, apply and rollback."""

from __future__ import annotations

from typing import Any, Dict

from flask_login import login_required

from aiguard.plan import THREAT_TRACKS, PlanOptions
from aiguard.preflight import CHECK_IDS, TITLES

from ..consent import with_consent
from ..errors import BadInput, ok_response
from ..guards import (
    api,
    client_id,
    gateway_context,
    provider_field,
    start_job,
    use_session,
    user_id,
)
from ..inputs import (
    ID_RE,
    bool_field,
    choice_field,
    request_body,
    secret_field,
    text_field,
)
from ..limits import rate_limit
from ..services.apply import ApplyRun, approved_plan
from ..services.rollback import RollbackRun
from ..status import status_payload
from . import bp


@bp.route("/api/preflight", methods=["POST"])
@login_required
@api
def api_preflight():
    data = request_body()
    package = text_field(data, "package", label="The policy package", max_len=128)
    owner, entry, sess = use_session("run the checks again", gateway=True)
    rate_limit("preflight", "preflight")

    def run(job):
        report = sess.run_preflight(package=package, progress_cb=job.preflight_cb)
        return {"preflight": report.to_dict()}

    steps = [{"id": cid, "title": TITLES.get(cid, cid)} for cid in CHECK_IDS]
    return start_job(owner, entry, "preflight", run, steps=steps, label="preflight")


# --------------------------------------------------------------------------- API: configure


@bp.route("/api/lakera", methods=["POST"])
@login_required
@api
def api_lakera():
    ctx = gateway_context()
    data = request_body()
    use_saved = bool_field(data, "use_saved")
    key = ""
    if not use_saved:
        key = secret_field(data, "api_key", label="The Guard API key", max_len=512) or ""
    project_id = text_field(data, "project_id", label="The project ID", required=True, max_len=200)
    direct = bool_field(data, "direct_check")
    owner, entry, sess = use_session("check the key again", create=True)
    if use_saved:
        saved = ctx.saved_key_view(sess)
        if not saved["usable"]:
            raise BadInput("The key saved in Settings cannot be used here" if saved["exists"]
                           else "No key is saved in Settings", field="use_saved",
                           code="web.saved_key_refused", why=saved["reason"],
                           fix=["Enter the Guard API key on this page"])
        key = ctx.saved_lakera_key()
    rate_limit("lakera", "key check")
    had_plan = sess.plan is not None
    result = sess.set_lakera(key, project_id or "", direct_check=direct)
    plan_cleared = had_plan and sess.plan is None
    return ok_response({"lakera": result, "plan_cleared": plan_cleared,
                        "status": status_payload(owner, entry)})


def _plan_options(data: Dict[str, Any], gateway: str) -> PlanOptions:
    opts = data.get("options")
    if opts is None:
        opts = {}
    if not isinstance(opts, dict):
        raise BadInput("options must be an object", field="options")
    return PlanOptions(
        gateway=gateway,
        package=text_field(opts, "package", label="The policy package", max_len=128),
        profile_name=text_field(opts, "profile_name", label="The threat profile name",
                                max_len=100, default="AIGuard-Demo") or "AIGuard-Demo",
        rule_name=text_field(opts, "rule_name", label="The threat rule name", max_len=100,
                             default="AI Guard Demo") or "AI Guard Demo",
        track=choice_field(opts, "track", THREAT_TRACKS, label="Track", default="Log"),
        scope=text_field(opts, "scope", label="The protected scope", max_len=128,
                         default="client") or "client",
        moderation=bool_field(opts, "moderation"),
        lakera_project_id=text_field(opts, "lakera_project_id", label="The project ID",
                                     max_len=200),
        install=bool_field(opts, "install", default=True),
    )


@bp.route("/api/plan", methods=["POST"])
@login_required
@api
def api_plan():
    data = request_body()
    template = choice_field(data, "template", ("ai-agent-security", "https-inspection"),
                            label="The template", default="ai-agent-security")
    owner, entry, sess = use_session("build the plan again", gateway=True)
    rate_limit("plan", "plan")
    if template == "https-inspection":
        plan = sess.build_https_plan(add_rule=bool_field(data, "add_rule"))
    else:
        plan = sess.build_plan(_plan_options(data, sess.gateway.name))
    view = with_consent(plan.to_dict())
    return ok_response({"plan": view, "consent": view["consent"],
                        "status": status_payload(owner, entry)})


# --------------------------------------------------------------------------- API: apply, undo


@bp.route("/api/apply", methods=["POST"])
@login_required
@api
def api_apply():
    data = request_body()
    plan_id = text_field(data, "plan_id", label="The plan id", required=True, max_len=64,
                         pattern=ID_RE)
    confirm = bool_field(data, "confirm", default=True)
    approver = text_field(data, "approver", label="Your name", max_len=100)
    provider = provider_field(data) if data.get("provider") else "openai"
    owner, entry, sess = use_session("approve the plan again", connected=True)
    plan = approved_plan(sess, plan_id, data.get("typed"), data.get("acknowledge"))
    rate_limit("apply", "approval")
    who = dict(client_id(owner), approved_by=user_id(), approver=approver)
    change = ApplyRun(gateway_context(), entry, plan, provider=provider, confirm=confirm, who=who)
    return start_job(owner, entry, "apply", change.run, steps=change.steps(),
                     target={"plan_id": plan.plan_id}, may_change=True,
                     label="install" if change.is_demo else "HTTPS fix",
                     operation="apply" if change.is_demo else "https-fix")


@bp.route("/api/rollback", methods=["POST"])
@login_required
@api
def api_rollback():
    data = request_body()
    rid = text_field(data, "rollback_id", label="The rollback id", required=True, max_len=64,
                     pattern=ID_RE) or ""
    install = bool_field(data, "install", default=True)
    if data.get("acknowledge", True) is not True:
        raise BadInput("Tick the box to confirm you understand what will change",
                       code="web.not_acknowledged", field="acknowledge")
    approver = text_field(data, "approver", label="Your name", max_len=100)
    owner, entry, _sess = use_session("roll back again", connected=True)
    rate_limit("rollback", "rollback")
    who = dict(client_id(owner), approved_by=user_id(), approver=approver)
    undo = RollbackRun(entry, rid, install=install, who=who)
    return start_job(owner, entry, "rollback", undo.run, steps=undo.steps() or None,
                     target=undo.target, may_change=True, label="rollback %s" % rid)
