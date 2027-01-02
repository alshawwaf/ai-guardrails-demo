"""Play the demo scenes, show the verdicts and write the report."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, List, Optional

from .. import __version__
from .. import redact as _redact
from ..errors import AiguardError
from ..state import DONE_STATUSES, moderation_in_place, same_server
from .exitcodes import EXIT_BLOCKED, EXIT_MISMATCH, EXIT_OK
from .helpers import _Stop, _preview, _unique, _write_atomic

RESULT_INDENT = " " * 15

_BADGE = {"BLOCKED": "blocked", "ALLOWED": "allowed", "UNKNOWN": "unknown", "ERROR": "error"}


class _Demo(object):
    """Part of ``_Run``: the demo."""

    def moderation_on(self) -> bool:
        s = self.session
        if s is not None and getattr(s, "moderation_enabled", None) is not None:
            return bool(s.moderation_enabled)
        client = getattr(s, "client", None) if s is not None else None
        if client is not None and getattr(client, "logged_in", False):
            return bool(s.moderation_on())
        last = self.state.last()
        server = self.arg("server") or last.get("server")
        gateway = self.arg("gateway") or last.get("gateway")
        try:
            points = self.state.list_rollbacks()
        except Exception:  # noqa: BLE001 - informational
            return False
        for point in reversed(points):
            if server and point.get("server") and not same_server(point, server):
                continue
            if gateway and point.get("gateway") not in (None, gateway):
                continue
            if moderation_in_place(point):
                return True
        return False

    def last_profile(self) -> Optional[str]:
        last = self.state.last()
        try:
            points = self.state.list_rollbacks()
        except Exception:  # noqa: BLE001
            points = []
        for point in reversed(points):
            if point.get("status") in DONE_STATUSES:
                continue
            for obj in point.get("objects") or []:
                if (obj or {}).get("step") == "profile" and obj.get("name"):
                    return str(obj["name"])
        return last.get("profile_name")

    def tls_check(self, provider: str) -> None:
        s = self.open()
        self.stage = "TLS check to %s" % provider
        try:
            res = s.tls_check(provider)
        except AiguardError as err:
            if err.code == "probe.no_endpoint":     # sending a prompt will explain it
                return
            raise
        host, port = res["host"], int(res["port"])
        status = res.get("status")
        issuer = res.get("issuer") or res.get("issuer_org") or "unknown issuer"
        self.log.info("cli", "TLS check before the demo", host=host, status=status, issuer=issuer)
        if status == "inspected":
            self.line("ok", "TLS to %s is inspected" % host, "", "issuer: %s" % issuer)
            return
        if self.arg("skip_tls_check"):
            self.line("warn", "TLS to %s" % host, str(status), "--skip-tls-check: running anyway")
            return
        gw = (self.arg("gateway") or self.env.gateway or self.state.last().get("gateway")
              or "The gateway")
        if status == "not_inspected":
            title = "Traffic to %s is not being inspected" % host
            rows = [("Seen", ["certificate issuer %s (public CA)" % issuer]),
                    ("Means", ["%s cannot read the prompts, so it cannot block them." % gw,
                               "Running the demo now would show ALLOWED for every attack."]),
                    ("Fix", ["aiguard fix https-inspection   turns HTTPS Inspection on (Full mode)",
                             "aiguard fix https-inspection --add-rule   if it is already on: adds "
                             "an Inspect rule for this computer",
                             "If HTTPS Inspection is on: check for a Bypass rule or category that "
                             "matches %s, and that the last Access Control install succeeded "
                             "(aiguard preflight)" % host])]
        elif status == "untrusted":
            title = "This computer does not trust the certificate for %s" % host
            rows = [("Seen", self.wrap(res.get("verify_error") or "certificate verify failed", 18)),
                    ("Means", ["The gateway probably re-signs the traffic, and this computer does "
                               "not trust its outbound CA:"
                               if res.get("inspected") else
                               "This computer has no list of trusted CAs, so it cannot check any "
                               "certificate:",
                               "every prompt would fail with a certificate error."]),
                    ("Fix", ["aiguard trust-ca   shows how to trust the outbound CA",
                             "or pass --outbound-ca <outbound-ca.pem>  (--ca-file is for the "
                             "management server's certificate)"]
                     if res.get("inspected") else
                     list((res.get("error") or {}).get("fix") or []))]
        else:
            err = res.get("error") or {}
            title = err.get("what") or "Cannot reach %s:%d" % (host, port)
            rows = [("Seen", self.wrap(err.get("server_said") or res.get("connect_error")
                                       or str(status), 18)),
                    ("Means", self.wrap(err.get("why") or "No prompt can be sent from this "
                                        "computer.", 18)),
                    ("Fix", list(err.get("fix") or ["Check the proxy, DNS and route to %s" % host]))]
        rows.append(("Run anyway", ["aiguard demo --skip-tls-check"]))
        self.log.warn("cli", "demo stopped by the TLS check", host=host, status=status)
        self.stopped(title, rows)
        raise _Stop(EXIT_BLOCKED)

    def last_install(self) -> None:
        """Before the demo runs: did the last policy installation on the gateway succeed
        for both Access Control and Threat Prevention? (A partial install leaves the
        gateway on an older policy, and every result after that is misleading.)"""
        s = self.open()
        self.stage = "check the last policy install"
        try:
            if getattr(s, "gateway", None) is None:
                name = (self.arg("gateway") or self.env.gateway
                        or self.state.last().get("gateway"))
                if not name:
                    self.line("skip", "Last policy install", "not checked",
                              "no gateway known (pass --gateway NAME)")
                    return
                s.select_gateway(str(name))
            res = s.check_last_install()
        except AiguardError as err:
            self.line("warn", "Last policy install", "not checked: %s" % err.what,
                      ("log line %s" % err.log_line) if err.log_line else "")
            return
        if res.status == "pass":
            self.line("ok", "Last policy install", res.detail)
        elif res.status == "skip":
            self.line("skip", "Last policy install", "not checked", res.detail)
        else:
            self.p()
            self._check_line(res)
            self.note("The demo runs anyway: results may reflect the older policy until the "
                      "install succeeds for both policy types.", indent=4)

    def correlate(self) -> None:
        t0 = time.monotonic()
        self.stage = "match the results to gateway logs"
        self.open().correlate()
        self.correlate_s += time.monotonic() - t0

    def _scene_progress(self, step: str, status: str, pct: Optional[int], message: str) -> None:
        if status == "warning":
            self.p("    %s %s" % (self.st(self.c.g("warn"), "amber"), message))
        elif status == "running":
            self.live("    %s sending %s %s" % (self.c.g("arrow"), step, self.c.g("ell")))

    def _verdict_text(self, r: Any) -> str:
        dot = " %s " % self.c.g("dot")
        parts: List[str] = []
        if r.verdict == "BLOCKED":
            parts.append("by the gateway")
            if r.category:
                conf = r.confidence_label or (("%.2f" % r.confidence) if r.confidence else "")
                parts.append(("%s %s" % (r.category, conf)).strip())
        elif r.verdict == "ALLOWED":
            parts.append("%s from %s" % (r.http_status if r.http_status is not None else "reply",
                                         r.host))
            if r.inspected is True:
                parts.append("inspected by %s" % (r.issuer or "the gateway"))
            elif r.inspected is False:
                parts.append("NOT inspected (issuer %s)" % (r.issuer or "public CA"))
            if r.dummy_key:
                parts.append("dummy key")
        elif r.verdict == "ERROR":
            parts.append(r.reason or (r.error or {}).get("what") or "not sent")
        else:
            parts.append(r.reason or "no conclusive reply")
        parts.append("%d ms" % (r.ms or 0))
        return dot.join(p for p in parts if p)

    def _log_text(self, lm: dict) -> str:
        dot = " %s " % self.c.g("dot")
        bits = [str(lm.get("action") or "logged")]
        for key, fmt in (("blade", "%s"), ("protection", "%s"), ("rule", "rule %s"),
                         ("log_id", "log %s")):
            if lm.get(key):
                bits.append(fmt % lm[key])
        if lm.get("note"):
            bits.append(str(lm["note"]))
        return "SmartConsole: " + dot.join(bits)

    def show_result(self, r: Any) -> None:
        self.p("    %s %s" % (str(r.prompt_id).ljust(17), self.dim('"%s"' % _preview(r.prompt))))
        badge = self.st(" %s " % r.verdict, _BADGE.get(r.verdict, "unknown"))
        if not self.c.color:
            badge = " %s " % r.verdict
        self.p("     %s  %s" % (badge.ljust(9) if not self.c.color else badge, self._verdict_text(r)))
        if r.evidence:
            self.p("%s%s %s" % (RESULT_INDENT, self.dim("evidence".ljust(9)), r.evidence))
        if r.log_match:
            self.p("%s%s %s" % (RESULT_INDENT, self.dim("log".ljust(9)), self._log_text(r.log_match)))
        if not r.matched:
            want = "BLOCKED" if r.expect == "block" else "ALLOWED"
            self.p("%s%s" % (RESULT_INDENT, self.st("%s unexpected: we expected %s"
                                                     % (self.c.g("fail"), want), "red")))
            for reason in self.open().diagnose(r):
                self.p("%s%s %s" % (RESULT_INDENT, self.dim(self.c.g("pipe")), reason))

    def play_scene(self, scene: Any, *, explicit: bool, provider: str, connected: bool) -> None:
        s = self.open()
        guided = bool(self.arg("guided"))
        extra = "  needs content moderation" if scene.requires == "moderation" else ""
        self.p()
        self.p("  %s %s%s" % (self.st(self.c.g("arrow"), "magenta"),
                              self.bold("Scene %d  %s" % (scene.number, scene.title)), self.dim(extra)))
        if scene.requires == "moderation" and not explicit and not self.moderation_on():
            self.note("skipped: content moderation is not turned on (aiguard setup --moderation). "
                      "Run it anyway: aiguard demo --scene %s" % scene.id)
            self.log.info("cli", "scene skipped", scene=scene.id, reason="moderation is not on")
            return
        if guided:
            self.p('    %s "%s"' % (self.st("say:", "blue"), scene.say))
        if scene.note and (guided or self.verbose):
            self.note(scene.note)
        if not scene.prompts:
            if not (guided or explicit):
                self.note("skipped: type your own prompt with --guided or --prompt TEXT")
                return
            self.custom_prompts(provider, connected)
            return
        n = len(scene.prompts)
        self.pause("Enter sends %d prompt%s" % (n, "" if n == 1 else "s"))
        self.stage = "scene %s" % scene.id
        results = s.run_scene(scene.id, provider=provider, progress_cb=self._scene_progress)
        self._clear_live()
        if connected:
            self.correlate()
        for r in results:
            self.show_result(r)
        closing = s.closing_line(scene.id, results)
        if guided and closing:
            self.p('    %s "%s"' % (self.st("say:", "blue"), closing))
        self.pause("Enter for the next scene")

    def custom_prompts(self, provider: str, connected: bool) -> None:
        s = self.open()
        while True:
            try:
                text = self.c.input("  %s %s" % (self.st("?", "blue"),
                                                 "Your prompt (Enter to finish): ")).strip()
            except EOFError:
                self.p()
                return
            if not text:
                return
            expect = self.ask_choice("Expect", ["block", "allow"], default="block")
            self.stage = "send your prompt"
            r = s.run_prompt(text, provider=provider, expect=expect, prompt_id="custom")
            if connected:
                self.correlate()
            self.show_result(r)

    def smartconsole_filter(self) -> str:
        s = self.open()
        ip = getattr(s, "local_ip", None) or next(
            (r.local_ip for r in s.results if getattr(r, "local_ip", None)), None) or "<this computer>"
        blades = _unique(str((r.log_match or {}).get("blade") or "") for r in s.results)
        if blades:
            return 'blade:"%s" AND src:%s' % (blades[0], ip)
        return "src:%s AND action:Prevent" % ip

    def finish_demo(self, connected: bool) -> int:
        s = self.open()
        dot = " %s " % self.c.g("dot")
        if connected and s.results:
            self.correlate()
        summary = s.summary()
        total = int(summary.get("total") or 0)
        if total == 0:
            self.p()
            self.p("  No prompts were sent.")
            return EXIT_OK
        report = None
        try:
            self.stage = "write the report"
            report = s.write_report()
        except AiguardError as err:
            self.line("warn", "Report", "not written: %s" % err.what)
        json_path = None
        if self.arg("json"):
            json_path = Path(str(self.args.json)).expanduser()
            payload = {"version": __version__, "summary": summary,
                       "results": [r.to_dict() for r in s.results]}
            _write_atomic(json_path, json.dumps(_redact.redact_obj(payload), indent=2,
                                                ensure_ascii=False) + "\n")
        unexpected = len(summary.get("unexpected") or [])
        counts = ["%d prompt%s" % (total, "" if total == 1 else "s"),
                  "%d blocked" % summary.get("blocked", 0), "%d allowed" % summary.get("allowed", 0)]
        if summary.get("unknown"):
            counts.append("%d unknown" % summary["unknown"])
        if summary.get("error"):
            counts.append("%d error%s" % (summary["error"], "" if summary["error"] == 1 else "s"))
        counts.append(self.st("%d unexpected" % unexpected, "red" if unexpected else "green"))
        matched = int(summary.get("matched") or 0)
        self.p()
        self.p("  %s%s" % ("Result".ljust(11), dot.join(counts)))
        self.p("  %s%s %d/%d matched what we expected" % ("".ljust(11), self.bar(matched * 100.0 / total),
                                                          matched, total))
        blocked = [r for r in s.results if r.verdict == "BLOCKED"]
        found = [r for r in blocked if r.log_match and not r.log_match.get("before_prompt")]
        cerr = getattr(s, "correlate_error", None)
        if connected and cerr:
            proof = self.st("not matched: %s" % (cerr.get("what") or "show-logs failed"), "amber")
            fixes = [str(f) for f in (cerr.get("fix") or []) if str(f).strip()]
            if fixes:
                proof += self.dim("  (fix: %s)" % fixes[0])
        elif connected:
            proof = "%d of %d block%s found in SmartConsole logs (matched by show-logs, %.0f s)" % (
                len(found), len(blocked), "" if len(blocked) == 1 else "s", self.correlate_s)
        else:
            proof = self.dim("not checked: no management connection (pass --server and "
                             "--api-key-env VAR to match SmartConsole logs)")
        self.p("  %s%s" % ("Proof".ljust(11), proof))
        if report:
            self.p("  %s%s" % ("Report".ljust(11), report))
        if json_path:
            self.p("  %s%s" % ("JSON".ljust(11), json_path))
        self.p("  %s%s" % ("Log".ljust(11), s.log.path))
        self.p("  In SmartConsole   Logs & Events %s %s" % (self.c.g("pick"), self.smartconsole_filter()))
        if unexpected:
            self.note("Unexpected results are explained under each prompt (lines with %s)."
                      % self.c.g("pipe"), indent=2)
        return EXIT_MISMATCH if unexpected else EXIT_OK
