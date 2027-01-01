"""Preflight, key, plan, apply and rollback."""

from __future__ import annotations

from typing import Any, Dict

from flask_login import login_required

from aiguard.errors import AiguardError
from aiguard.plan import THREAT_TRACKS, PlanOptions
from aiguard.preflight import CHECK_IDS, TITLES

from ..consent import plan_consent, with_consent
from ..errors import BadInput, ok_response
from ..guards import (
    api,
    client_id,
    gateway_context,
    log_path_of,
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
from ..jobs import JobFailure, error_dict
from ..limits import rate_limit
from ..status import status_payload
from ..webtext import web_text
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
        opts = data.get("options")
        if opts is None:
            opts = {}
        if not isinstance(opts, dict):
            raise BadInput("options must be an object", field="options")
        options = PlanOptions(
            gateway=sess.gateway.name,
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
        plan = sess.build_plan(options)
    view = with_consent(plan.to_dict())
    return ok_response({"plan": view, "consent": view["consent"],
                        "status": status_payload(owner, entry)})


# --------------------------------------------------------------------------- API: apply


@bp.route("/api/apply", methods=["POST"])
@login_required
@api
def api_apply():
    ctx = gateway_context()
    data = request_body()
    plan_id = text_field(data, "plan_id", label="The plan id", required=True, max_len=64,
                         pattern=ID_RE)
    typed = data.get("typed")
    acknowledge = data.get("acknowledge")
    confirm = bool_field(data, "confirm", default=True)
    approver = text_field(data, "approver", label="Your name", max_len=100)
    provider = provider_field(data) if data.get("provider") else "openai"
    owner, entry, sess = use_session("approve the plan again", connected=True)
    plan = sess.plan_by_id(plan_id) or sess.plan or sess.https_plan
    if plan is None:
        raise BadInput("There is no plan to approve", code="web.no_plan", status=409,
                       fix=["Build the plan on Configure, review it, then approve it here"])
    if plan_id != plan.plan_id:
        raise BadInput("The plan changed since you reviewed it (approved %s, current %s)"
                       % (plan_id, plan.plan_id), code="web.plan_mismatch", field="plan_id",
                       why="Approval is tied to the exact plan you saw.",
                       fix=["Review the plan shown on this page and approve it again"])
    if not isinstance(typed, str) or typed.strip() != "APPROVE":
        raise BadInput("Type APPROVE (in capitals) to confirm", code="web.not_approved",
                       field="typed", fix=["Type APPROVE in the box, tick the checkbox, then "
                                           "press Approve and install"])
    if acknowledge is not True:
        raise BadInput("Tick the box to confirm you understand what will change",
                       code="web.not_acknowledged", field="acknowledge")
    plan_dict = plan.to_dict()
    if plan.published:
        raise BadInput("Plan %s was already applied" % plan.plan_id, code="web.plan_applied",
                       status=409,
                       why="An approved plan runs once. Its changes were published (and may "
                           "have been rolled back since), so this plan cannot run again.",
                       state="This request changed nothing. The changes of the earlier approval "
                             "were published.",
                       fix=["Build a new plan on Configure (it updates the objects that exist "
                            "now), review it, then approve it here"])
    rate_limit("apply", "approval")
    user = user_id()
    consent = plan_consent(plan_dict)
    who = dict(client_id(owner), approved_by=user, approver=approver)
    template = plan.template
    do_confirm = bool(confirm and template == "ai-agent-security"
                      and any(s.get("kind") == "install" for s in plan_dict.get("steps") or []))
    gw_name = plan_dict.get("gateway")
    # the plan's own options (not the display copy, which is redacted)
    options = dict(plan.options)

    def run(job):
        import datetime as _dt

        approved_at = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        sess.log.info("approval", "plan approved in the web console", plan_id=plan_id,
                      template=template, gateway=gw_name, consent=consent["text"],
                      checkbox=consent["checkbox"], **who)
        _verify_plan(job, sess, plan_id, options)
        res = sess.apply(plan_id, progress_cb=job.progress_cb)
        out = res.to_dict()
        out["approved_by"] = user
        out["approver"] = approver
        out["approved_at"] = approved_at
        # Published and installed, but an optional step (a gateway script such as content
        # moderation) needs to be done by hand: the policy is live, so check enforcement.
        partial = (not res.ok) and bool(res.installed)
        if not res.ok and not partial:
            err = res.error.to_dict() if res.error is not None else {
                "what": res.message or "The change did not complete", "server_said": None,
                "why": None, "fix": [], "state": out.get("state"), "code": "plan.failed",
                "log_line": None}
            if do_confirm:
                job.update("confirm", "skipped", None,
                           "Not run: the policy was not installed" if res.published else
                           "Not run: nothing was published")
            raise JobFailure(err, {"apply": out})
        if partial:
            out["partial"] = True
            sess.log.warn("web", "published and installed; one step needs attention",
                          plan_id=plan_id, error=(res.error.what if res.error else None))
        if do_confirm and res.installed:
            job.update("confirm", "running", None, "Sending one test prompt, expecting a block")
            try:
                ctx.refresh_provider_keys(sess)
                r = sess.confirm_enforcement(provider)
                rd = r.to_dict()
                check = sess.enforcement or {}
                ok = bool(check.get("confirmed"))
                diag = list(check.get("diagnosis") or [])
                ctx.record(rd, gateway=gw_name, kind="enforcement", user=user,
                           diagnosis=diag, log=sess.log)
                out["enforcement"] = {"confirmed": ok, "result": rd, "diagnosis": diag}
                job.update("confirm", "done" if ok else "warning", 100,
                           "Blocked as expected" if ok else
                           "Stopped, but not provably by the gateway: see the reasons below"
                           if r.verdict == "BLOCKED" else
                           "Not blocked (%s): see the reasons below" % r.verdict)
            except AiguardError as exc:
                out["enforcement"] = {"confirmed": False,
                                      "error": error_dict(exc, log_path=log_path_of(entry))}
                job.update("confirm", "failed", None, exc.what)
        elif do_confirm:
            job.update("confirm", "skipped", None, "Not run: policy was not installed")
        return {"apply": out}

    steps = [{"id": "verify", "title": "Check the plan against the server again (read-only)"}]
    steps += [{"id": s.get("id"), "title": web_text(s.get("describe") or s.get("id"))}
              for s in plan_dict.get("steps") or []]
    if do_confirm:
        steps.append({"id": "confirm", "title": "Confirm enforcement: send one test prompt, "
                                                "expect a block"})
    demo = template == "ai-agent-security"
    return start_job(owner, entry, "apply", run, steps=steps, target={"plan_id": plan_id},
                     may_change=True, label="install" if demo else "HTTPS fix",
                     operation="apply" if demo else "https-fix")


def _verify_plan(job: Any, sess: Any, plan_id: str, options: Dict[str, Any]) -> None:
    """Build the plan again (read-only) right before applying it, so what runs is decided
    on what the server holds now (who owns each object, what exists, the current key).
    A different plan id refuses the approval: the user reviews the new plan."""
    job.update("verify", "running", None, "Reading the objects again (read-only)")
    try:
        fresh = sess.build_plan(PlanOptions(**options))
    except AiguardError as exc:
        job.update("verify", "failed", None, exc.what)
        raise
    if fresh.plan_id == plan_id:
        job.update("verify", "done", 100, "The server still matches the plan you approved")
        return
    job.update("verify", "failed", None, "The plan is now %s" % fresh.plan_id)
    sess.log.warn("approval", "the plan changed between review and approval: nothing applied",
                  approved=plan_id, now=fresh.plan_id)
    raise JobFailure({
        "type": "BadInput", "code": "web.plan_mismatch",
        "what": "The server changed since you reviewed the plan (approved %s, now %s)"
                % (plan_id, fresh.plan_id),
        "server_said": None,
        "why": "Approval is tied to the exact plan you saw. Read again just now, an object was "
               "added, changed or removed on the management server, or the key or options "
               "changed.",
        "fix": ["Review the new plan on this page and approve it if it is what you want"],
        "state": "Nothing was changed.", "details": {"approved": plan_id, "now": fresh.plan_id},
        "log_line": None}, {"plan": with_consent(fresh.to_dict())})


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
    owner, entry, sess = use_session("roll back again", connected=True)
    point = sess.state.get_rollback(rid) or {}
    rate_limit("rollback", "rollback")
    who = dict(client_id(owner), approved_by=user_id(),
               approver=text_field(data, "approver", label="Your name", max_len=100))

    def run(job):
        sess.log.info("approval", "rollback started in the web console", rollback_id=rid,
                      install=install, gateway=point.get("gateway"), **who)
        res = sess.rollback(rid, progress_cb=job.progress_cb, install=install)
        out = res.to_dict()
        if not res.ok:
            err = res.error.to_dict() if res.error is not None else {
                "what": res.message or "The rollback did not complete", "server_said": None,
                "why": None, "fix": [], "state": out.get("state"), "code": "plan.failed",
                "log_line": None}
            raise JobFailure(err, {"rollback": out})
        return {"rollback": out}

    steps = [{"id": "undo-%s" % e.get("step"), "title": web_text(e.get("describe") or "Undo")}
             for e in reversed(point.get("objects") or [])]
    steps.append({"id": "publish", "title": "Publish the session"})
    if install:
        steps.append({"id": "install", "title": "Install the policy of %s on %s"
                      % (point.get("package"), point.get("gateway"))})
    return start_job(owner, entry, "rollback", run, steps=steps if point else None,
                     target={"rollback_id": rid, "plan_id": str(point.get("plan_id") or "")},
                     may_change=True, label="rollback %s" % rid)
