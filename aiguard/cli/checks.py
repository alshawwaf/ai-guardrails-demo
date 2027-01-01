"""The preflight checks and the HTTPS Inspection fix."""

from __future__ import annotations

from typing import Any

from ..errors import PlanError


class _Checks(object):
    """Part of ``_Run``: preflight."""

    def _check_line(self, c: Any) -> None:
        pipe = self.dim(self.c.g("pipe"))
        if c.status == "pass":
            self.p("  %s %s" % (self.st(self.c.g("ok"), "green"), c.title))
            if self.verbose and c.detail:
                for ln in self.wrap(c.detail, 6):
                    self.p("  %s %s" % (pipe, self.dim(ln)))
            return
        if c.status == "skip":
            self.p("  %s %s  %s" % (self.dim(self.c.g("dash")), self.dim(c.title), self.dim("skipped")))
            if self.verbose and c.detail:
                for ln in self.wrap(c.detail, 6):
                    self.p("  %s %s" % (pipe, self.dim(ln)))
            return
        blocking = c.status == "fail" and c.blocking
        sym, color, tag = ((self.c.g("fail"), "red", "blocking") if blocking
                           else (self.c.g("warn"), "amber", "warning"))
        head = "%s %s" % (sym, c.title)
        pad = max(2, self.c.width - 14 - len(head))
        self.p("  %s%s%s" % (self.st(head, color), " " * pad, self.st(tag, color)))
        for ln in self.wrap(c.detail, 6):
            self.p("  %s %s" % (pipe, ln))
        said = getattr(c, "server_said", None)
        if said:
            lines = [ln.strip() for ln in str(said).splitlines() if ln.strip()]
            for i, raw in enumerate(lines[:6]):
                for j, ln in enumerate(self.wrap(raw, 11)):
                    label = "Said" if i == 0 and j == 0 else ""
                    self.p("  %s %s %s" % (pipe, self.dim(label.ljust(4)), ln))
        evidence = list((c.evidence or {}).items())
        if c.id == "last_install" and not self.verbose:
            keep = ("not-installed", "failed-task-start", "access-policy-installation-date",
                    "threat-policy-installation-date")
            evidence = [(k, v) for k, v in evidence if k in keep]
        if evidence and (self.verbose or c.id in ("tls_path", "outbound_ca", "gw_version",
                                                  "api_version", "last_install")):
            for k, v in evidence[: (None if self.verbose else 4 if c.id == "last_install" else 3)]:
                self.p("  %s %s %s" % (pipe, self.dim("Seen".ljust(4)), "%s: %s" % (k, v)))
        for i, fix in enumerate(c.fix or []):
            label = "Fix" if i == 0 else ""
            text = str(fix)
            if text[:3].lower() == "or ":
                label, text = "Or", text[3:]
            self.p("  %s %s %s" % (pipe, self.bold(label.ljust(4)), text))

    def preflight(self) -> Any:
        s = self.open()
        self.stage = "preflight"
        report = s.run_preflight()
        for c in report.checks:
            self._check_line(c)
        lines = [c.log_line for c in report.checks if c.log_line]
        parts = [self.st("%d passed" % report.passed, "green")]
        if report.failed_blocking:
            parts.append(self.st("%d blocking" % report.failed_blocking, "red"))
        if report.warnings:
            parts.append(self.st("%d warning%s" % (report.warnings, "" if report.warnings == 1 else "s"),
                                 "amber"))
        if report.skipped:
            parts.append(self.dim("%d skipped" % report.skipped))
        where = ("details in the log, lines %d%s%d" % (min(lines), self.c.g("dash"), max(lines))
                 if lines else "")
        self.p()
        self.p("  %s  %s   %s" % (self.bold("Preflight"), (" %s " % self.c.g("dot")).join(parts),
                                  self.dim(where)))
        return report

    def offer_https_fix(self, gw: Any, report: Any) -> Any:
        fixable = report.fixable()
        add_rule = "https-rule" in fixable and "https-inspection" not in fixable
        if "https-inspection" not in fixable and not add_rule:
            return report
        self.p()
        question = ("Add an Inspect rule for this computer on %s now?" % gw.name if add_rule
                    else "Fix HTTPS Inspection on %s now?" % gw.name)
        if not self.ask_yes_no(question, default=False):
            return report
        if self.https_fix(gw, add_rule=add_rule, use_flag=False) != "applied":
            return report
        self.section(None, 0, "Preflight again")
        return self.preflight()

    def https_fix(self, gw: Any, *, add_rule: bool = False, use_flag: bool = True) -> str:
        """Turn HTTPS Inspection on through the engine. Returns applied | cancelled |
        unsupported (the reason was printed)."""
        s = self.open()
        self.stage = "plan HTTPS Inspection for %s" % gw.name
        try:
            plan = s.build_https_plan(add_rule=add_rule)
        except PlanError as err:
            if err.code == "plan.no_outbound_ca":
                self.render_error(err, header="HTTPS Inspection cannot be turned on yet")
                return "unsupported"
            raise
        gw_step = plan.step("https_gateway") or next(
            (st for st in plan.steps if st.kind == "set"), None)
        if gw_step is not None and gw_step.action == "manual":
            from ..preflight import HTTPS_FIX
            self.p()
            self.p("  %s This management server cannot turn HTTPS Inspection on through the "
                   "Management API. Do it in SmartConsole:" % self.st(self.c.g("warn"), "amber"))
            for i, text in enumerate(list(gw_step.manual_steps) + HTTPS_FIX(gw.name)[1:], 1):
                self.p("      %d. %s" % (i, text[3:] if text[:3].lower() == "or " else text))
            return "unsupported"
        self.p()
        self.show_plan(plan, title="Planned change")
        if not self.approve(plan, use_flag=use_flag):
            self.cancelled()
            return "cancelled"
        self.p()
        self.apply(plan)
        self.line("ok", "HTTPS Inspection", "on for %s" % gw.name,
                  "next: the demo computers must trust the outbound CA (aiguard trust-ca)")
        return "applied"
