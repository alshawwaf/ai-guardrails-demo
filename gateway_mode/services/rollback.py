"""Undo a rollback point."""

from __future__ import annotations

from typing import Any, Dict, List

from .. import store as _store
from ..jobs import Job, JobFailure, result_error
from ..webtext import person_text, web_text


class RollbackRun(object):
    """One rollback, run as a background job (``run`` is the job function). ``point`` is
    empty when the id is not known: the engine then refuses it with the known ids."""

    def __init__(self, entry: _store.Entry, rollback_id: str, *, install: bool,
                 who: Dict[str, Any]) -> None:
        self.entry = entry
        self.sess = entry.session
        self.rollback_id = rollback_id
        self.point: Dict[str, Any] = self.sess.state.get_rollback(rollback_id) or {}
        self.install = install
        self.who = dict(who)

    @property
    def target(self) -> Dict[str, str]:
        return {"rollback_id": self.rollback_id, "plan_id": str(self.point.get("plan_id") or "")}

    def steps(self) -> List[Dict[str, Any]]:
        if not self.point:
            return []
        steps = [{"id": "undo-%s" % e.get("step"), "title": web_text(e.get("describe") or "Undo")}
                 for e in reversed(self.point.get("objects") or [])]
        steps.append({"id": "publish", "title": "Publish the session"})
        if self.install:
            steps.append({"id": "install", "title": "Install the policy of %s on %s"
                          % (self.point.get("package"), self.point.get("gateway"))})
        return steps

    def run(self, job: Job) -> Dict[str, Any]:
        self.sess.log.info("approval", "rollback started in the web console",
                           rollback_id=self.rollback_id, install=self.install,
                           gateway=self.point.get("gateway"), **self.who)
        self.sess.used_by = person_text(self.who)
        self.entry.change_starts()
        res = self.sess.rollback(self.rollback_id, progress_cb=job.progress_cb,
                                 install=self.install)
        out = res.to_dict()
        if not res.ok:
            raise JobFailure(result_error(res, "The rollback did not complete"),
                             {"rollback": out})
        return {"rollback": out}
