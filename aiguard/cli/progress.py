"""Progress lines while a plan is applied or rolled back."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any, Dict, Optional

from .helpers import _preview

if TYPE_CHECKING:
    from .run import _Run


class _Progress(object):
    """``progress_cb`` for apply / rollback: one line per finished step, a live bar on a
    terminal while a step runs."""

    def __init__(self, run: _Run, plan: Any = None) -> None:
        self.run = run
        self.plan = plan
        self.t0: Dict[str, float] = {}

    def __call__(self, step_id: str, status: str, pct: Optional[int], message: str) -> None:
        try:
            self._handle(step_id, status, pct, message)
        except Exception:  # noqa: BLE001 - progress output must never break an apply
            pass

    def _step(self, step_id: str) -> Any:
        if self.plan is None:
            return None
        try:
            return self.plan.step(step_id)
        except Exception:  # noqa: BLE001
            return None

    def _handle(self, step_id: str, status: str, pct: Optional[int], message: str) -> None:
        run = self.run
        c = run.c
        step = self._step(step_id)
        name = step.command if step is not None and step.command else step_id
        now = time.monotonic()
        if status == "running":
            self.t0.setdefault(step_id, now)
            if pct is not None:
                run.live("  %s %s %s %3d%%" % (c.g("arrow"), name.ljust(21), run.bar(pct), int(pct)))
            else:
                run.live("  %s %s %s" % (c.g("arrow"), name.ljust(21), _preview(message, 50)))
            return
        sym = {"done": (c.g("ok"), "green"), "failed": (c.g("fail"), "red"),
               "skipped": (c.g("dash"), "dim"), "manual": (c.g("warn"), "amber"),
               "warning": (c.g("warn"), "amber")}.get(status, (c.g("dot"), "dim"))
        detail = self._detail(step, status, message)
        plain = "%s %s" % (name.ljust(21), detail)
        timing = ""
        if status in ("done", "failed") and step_id in self.t0:
            timing = "%6.1f s" % (now - self.t0[step_id])
        if timing:
            plain = plain.ljust(max(len(plain), 66)) + timing
        run.p("  %s %s" % (run.st(sym[0], sym[1]), plain))
        if status == "manual" and step is not None:
            for i, m in enumerate(step.manual_steps or [], 1):
                run.p("  %s%d. %s" % (" " * 24, i, m))

    def _detail(self, step: Any, status: str, message: str) -> str:
        if step is None:
            return message or ""
        to = self.run.c.g("to")
        if status == "done" and step.kind in ("add", "set") and step.display_payload:
            name = (step.display_payload or {}).get("name")
            if name:
                name = '"%s"' % name if "rule" in str(step.command or "") else str(name)
                return "%s  %s" % (name, (message or "").lower())
        if status == "done" and step.kind == "install":
            targets = ", ".join((step.display_payload or {}).get("targets") or [])
            return "%s %s %s  %s 100%%" % ((step.display_payload or {}).get("policy-package") or "",
                                            to, targets, self.run.bar(100))
        return message or step.describe or ""
