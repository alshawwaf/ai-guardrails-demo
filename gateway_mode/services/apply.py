"""Apply an approved plan: refuse, verify, apply, confirm enforcement."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from aiguard.errors import AiguardError
from aiguard.plan import PlanOptions

from .. import store as _store
from ..consent import plan_consent, with_consent
from ..context import GatewayContext
from ..errors import BadInput
from ..guards import log_path_of
from ..jobs import Job, JobFailure, error_dict, now_iso, result_error
from ..webtext import person_text, web_text

DEMO_TEMPLATE = "ai-agent-security"


def approved_plan(sess: Any, plan_id: Optional[str], typed: Any, acknowledge: Any) -> Any:
    """The plan this approval is for, or :class:`BadInput`. Approval is tied to the exact
    plan id, needs APPROVE and the checkbox, and works once."""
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
    if plan.published:
        raise BadInput("Plan %s was already applied" % plan.plan_id, code="web.plan_applied",
                       status=409,
                       why="An approved plan runs once. Its changes were published (and may "
                           "have been rolled back since), so this plan cannot run again.",
                       state="This request changed nothing. The changes of the earlier approval "
                             "were published.",
                       fix=["Build a new plan on Configure (it updates the objects that exist "
                            "now), review it, then approve it here"])
    return plan


class ApplyRun(object):
    """One approved plan, run as a background job (``run`` is the job function)."""

    def __init__(self, ctx: GatewayContext, entry: _store.Entry, plan: Any, *, provider: str,
                 confirm: bool, who: Dict[str, Any]) -> None:
        plan_dict = plan.to_dict()
        self.ctx = ctx
        self.entry = entry
        self.sess = entry.session
        self.plan_id = plan.plan_id
        self.template = plan.template
        self.gateway = plan_dict.get("gateway")
        self.plan_steps: List[Dict[str, Any]] = list(plan_dict.get("steps") or [])
        self.consent = plan_consent(plan_dict)
        # the plan's own options (not the display copy, which is redacted)
        self.options = dict(plan.options)
        self.provider = provider
        self.confirm = bool(confirm and self.is_demo
                            and any(s.get("kind") == "install" for s in self.plan_steps))
        self.who = dict(who)        # client_address, browser, approved_by, approver

    @property
    def is_demo(self) -> bool:
        return self.template == DEMO_TEMPLATE

    def steps(self) -> List[Dict[str, Any]]:
        steps = [{"id": "verify",
                  "title": "Check the plan against the server again (read-only)"}]
        steps += [{"id": s.get("id"), "title": web_text(s.get("describe") or s.get("id"))}
                  for s in self.plan_steps]
        if self.confirm:
            steps.append({"id": "confirm", "title": "Confirm enforcement: send one test prompt, "
                                                    "expect a block"})
        return steps

    @staticmethod
    def _why_not_confirmed(res: Any) -> str:
        if not res.published:
            return "Not run: nothing was published"
        if "unknown" in (res.install_status or {}).values():
            return "Not run: it is not known if the policy was installed"
        return "Not run: the policy was not installed"

    def run(self, job: Job) -> Dict[str, Any]:
        approved_at = now_iso()
        self.sess.log.info("approval", "plan approved in the web console", plan_id=self.plan_id,
                           template=self.template, gateway=self.gateway,
                           consent=self.consent["text"], checkbox=self.consent["checkbox"],
                           **self.who)
        self._verify(job)
        self.sess.used_by = person_text(self.who)
        self.entry.change_starts()
        res = self.sess.apply(self.plan_id, progress_cb=job.progress_cb)
        out = dict(res.to_dict(), approved_by=self.who.get("approved_by"),
                   approver=self.who.get("approver"), approved_at=approved_at)
        # Published and installed, but an optional step (a gateway script such as content
        # moderation) needs to be done by hand: the policy is live, so check enforcement.
        partial = (not res.ok) and bool(res.installed)
        if not res.ok and not partial:
            if self.confirm:
                job.update("confirm", "skipped", None, self._why_not_confirmed(res))
            raise JobFailure(result_error(res, "The change did not complete"), {"apply": out})
        if partial:
            out["partial"] = True
            self.sess.log.warn("web", "published and installed; one step needs attention",
                               plan_id=self.plan_id,
                               error=(res.error.what if res.error else None))
        if self.confirm and res.installed:
            out["enforcement"] = self._confirm(job)
        elif self.confirm:
            job.update("confirm", "skipped", None, "Not run: policy was not installed")
        return {"apply": out}

    def _verify(self, job: Job) -> None:
        """Build the plan again (read-only) right before applying it, so what runs is decided
        on what the server holds now (who owns each object, what exists, the current key).
        A different plan id refuses the approval: the user reviews the new plan."""
        job.update("verify", "running", None, "Reading the objects again (read-only)")
        try:
            fresh = self.sess.build_plan(PlanOptions(**self.options))
        except AiguardError as exc:
            job.update("verify", "failed", None, exc.what)
            raise
        if fresh.plan_id == self.plan_id:
            job.update("verify", "done", 100, "The server still matches the plan you approved")
            return
        job.update("verify", "failed", None, "The plan is now %s" % fresh.plan_id)
        self.sess.log.warn("approval",
                           "the plan changed between review and approval: nothing applied",
                           approved=self.plan_id, now=fresh.plan_id)
        raise JobFailure(_changed_since_review(self.plan_id, fresh.plan_id),
                         {"plan": with_consent(fresh.to_dict())})

    def _confirm(self, job: Job) -> Dict[str, Any]:
        """Send one test prompt that the gateway must block."""
        job.update("confirm", "running", None, "Sending one test prompt, expecting a block")
        try:
            self.ctx.refresh_provider_keys(self.sess)
            result = self.sess.confirm_enforcement(self.provider)
        except AiguardError as exc:
            job.update("confirm", "failed", None, exc.what)
            return {"confirmed": False,
                    "error": error_dict(exc, log_path=log_path_of(self.entry))}
        shown = result.to_dict()
        check = self.sess.enforcement or {}
        confirmed = bool(check.get("confirmed"))
        diagnosis = list(check.get("diagnosis") or [])
        self.ctx.record(shown, gateway=self.gateway, kind="enforcement",
                        user=self.who.get("approved_by"), diagnosis=diagnosis, log=self.sess.log)
        if confirmed:
            message = "Blocked as expected"
        elif result.verdict == "BLOCKED":
            message = "Stopped, but not provably by the gateway: see the reasons below"
        else:
            message = "Not blocked (%s): see the reasons below" % result.verdict
        job.update("confirm", "done" if confirmed else "warning", 100, message)
        return {"confirmed": confirmed, "result": shown, "diagnosis": diagnosis}


def _changed_since_review(approved: str, now: str) -> Dict[str, Any]:
    return BadInput(
        "The server changed since you reviewed the plan (approved %s, now %s)" % (approved, now),
        code="web.plan_mismatch",
        why="Approval is tied to the exact plan you saw. Read again just now, an object was "
            "added, changed or removed on the management server, or the key or options "
            "changed.",
        fix=["Review the new plan on this page and approve it if it is what you want"],
        details={"approved": approved, "now": now}).to_dict()
