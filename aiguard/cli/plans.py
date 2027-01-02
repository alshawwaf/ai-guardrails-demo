"""Ask for the plan options, show a plan, ask for approval and apply it."""

from __future__ import annotations

import json
import shlex
from typing import Any

from .. import redact as _redact
from ..errors import AiguardError, ApprovalError, LakeraError
from ..plan import PlanOptions
from .exitcodes import EXIT_ERROR
from .failures import _NoticeError
from .helpers import _Stop, _unique
from .progress import _Progress


class _Plans(object):
    """Part of ``_Run``: plans."""

    def setup_provider(self) -> str:
        s = self.open()
        prov = str(self.arg("provider") or "openai").lower()
        env = self.arg("provider_key_env")
        if env:
            key = self.env_secret("--provider-key-env", env, "the %s API key" % prov)
            s.set_provider_key(prov, key)
            self.provider_key_set = True
        if self.arg("model"):
            models = getattr(s, "models", None)
            if isinstance(models, dict):
                models[prov] = str(self.args.model)
        return prov

    def plan_options(self, gw: Any, *, wizard: bool) -> PlanOptions:
        s = self.open()
        last = self.state.last()
        dot = self.c.g("dot")
        profile_default = str(last.get("profile_name") or "AIGuard-Demo")
        if wizard:
            profile = self.ask_text("Threat profile name", default=profile_default,
                                    given=self.arg("profile_name"))
            self.line("info", "Prompt injection, jailbreaks", "Prevent",
                      "detectors of the AI Guardrails project policy")
            self.line("info", "Sensitive data in prompts", "Prevent",
                      "PII detectors of the project policy (if the policy has them)")
            given_mod = self.arg("moderation")
            moderation = self.ask_yes_no("Add content moderation", default=False, given=given_mod)
            self.p()
            self.note("AI Agent Security needs the Guard API key and the project ID. Check Point "
                      "Portal %s AI Security %s AI Guardrails %s Settings %s API Access (key) "
                      "and %s Projects (project ID)." % ((self.c.g("pick"),) * 5))
        else:
            profile = str(self.arg("profile_name") or profile_default)
            moderation = self.arg("moderation")
            if moderation is None:
                moderation = bool(last.get("moderation", False))
        rule = str(self.arg("rule_name") or last.get("rule_name") or "AI Guard Demo")
        track = str(self.arg("track") or "Log")
        scope = str(self.arg("scope") or "client")

        project = self.arg("project_id")
        attempts = 0
        while True:
            attempts += 1
            from_env = bool(self.arg("lakera_key_env"))
            if from_env:
                key = self.env_secret("--lakera-key-env", self.args.lakera_key_env,
                                      "the AI Agent Security (Guard) API key")
                self.line("ok", "Guard API key", "from $%s" % self.args.lakera_key_env,
                          "kept in memory, never written")
            else:
                key = self.ask_secret("Guard API key")
            if wizard:
                project = self.ask_text("Project ID", default=last.get("project_id"), given=project)
            elif not project:
                project = last.get("project_id")
                if project:
                    self.line("info", "Project ID", str(project), "from the last run")
                elif self.c.interactive:
                    project = self.ask_text("Project ID")
                else:
                    raise AiguardError(
                        "No AI Guardrails project ID", code="cli.no_project",
                        fix=["Pass --project-id <id> (Check Point Portal > AI Security > AI "
                             "Guardrails > Projects)"], state="Nothing was changed.")
            self.stage = "check the AI Agent Security key"
            try:
                info = s.set_lakera(key, project)
                break
            except LakeraError as err:
                if from_env or attempts >= 3 or not (wizard or self.c.interactive):
                    raise
                self.render_error(err)
                if not self.ask_yes_no("Try another key / project ID?", default=True):
                    raise _Stop(EXIT_ERROR)
                project = None
        key = ""  # noqa: F841 - the engine keeps it in memory; drop our reference
        if info.get("validated"):
            by = "the management server" if info.get("validated_by") == "management" else "Lakera"
            self.line("ok", "Key validated", "by %s" % by, info.get("message") or "")
        else:
            self.line("warn", "Key not validated yet", "", info.get("message") or "")
        for w in _unique(info.get("warnings") or []):
            self.p("    %s %s" % (self.st(self.c.g("warn"), "amber"), w))
        self.note("The key stays in memory for this run. The log shows it as %s."
                  % (info.get("masked_key") or _redact.MASK))
        try:
            self.state.set_last(profile_name=profile, rule_name=rule, moderation=bool(moderation),
                                project_id=project)
        except (ValueError, TypeError, OSError) as exc:
            self.log.warn("cli", "could not remember the plan options", error=str(exc))
        if not wizard:
            self.line("info", "Options", "%s %s rule \"%s\" %s scope %s %s moderation %s" % (
                profile, dot, rule, dot, scope, dot, "on" if moderation else "off"))
        return PlanOptions(gateway=gw.name, package=self.arg("package"), profile_name=profile,
                           rule_name=rule, track=track, scope=scope, moderation=bool(moderation),
                           lakera_project_id=project, install=not self.arg("no_install", False))

    def build_plan(self, options: PlanOptions) -> Any:
        self.stage = "build the plan"
        plan = self.open().build_plan(options)
        self.p()
        self.show_plan(plan)
        return plan

    def show_plan(self, plan: Any, title: str = "Planned changes") -> None:
        dot = self.c.g("dot")
        to = self.c.g("to")
        where = "server %s%s %s package %s %s target %s" % (
            plan.server, (" %s domain %s" % (dot, plan.domain)) if plan.domain else "", dot,
            plan.package, dot, plan.gateway)
        self.p("  %s  %s" % (self.bold(title), where))
        rule = self.dim(self.c.g("rule") * min(75, self.c.width - 4))
        self.p("  " + rule)
        changes = sum(1 for st in plan.steps if st.action in ("add", "update"))
        sym = {"add": ("+", "green"), "update": ("~", "amber"), "delete": ("-", "red"),
               "publish": (to, "blue"), "install": (to, "blue"), "script": (to, "blue"),
               "manual": ("!", "amber"), "none": ("=", "dim")}
        for stp in plan.steps:
            mark, color = sym.get(stp.action, (dot, "dim"))
            command = stp.command or "you do this"
            desc = stp.describe or stp.id
            if stp.action == "none":
                desc = "%s  (%s)" % (desc, stp.message or "already in place")
            elif stp.action == "manual":
                desc = "You do this: %s" % desc
            elif stp.kind == "publish":
                desc = "%s (%d change%s)" % (desc, changes, "" if changes == 1 else "s")
            elif stp.kind == "install":
                parts = [n for n, on in (("Access Control", (stp.display_payload or {}).get("access")),
                                         ("Threat Prevention",
                                          (stp.display_payload or {}).get("threat-prevention")))
                         if on]
                desc = "%s %s %s   %s" % (plan.package, to, ", ".join(
                    (stp.display_payload or {}).get("targets") or [plan.gateway]),
                    " + ".join(parts) + (" only" if len(parts) == 1 else ""))
            self.p("  %s %s %s" % (self.st(mark, color), command.ljust(21), desc))
            if stp.action == "manual":
                for i, m in enumerate(stp.manual_steps or [], 1):
                    self.p("  %s%d. %s" % (" " * 24, i, m))
            elif stp.kind in ("set", "script") and stp.rollback and stp.action != "none":
                # A new object is simply deleted again; a changed setting needs saying.
                self.p("  %s%s" % (" " * 24, self.dim("Rollback: %s" % stp.rollback["describe"])))
            if self.verbose and stp.display_payload:
                for ln in json.dumps(stp.display_payload, indent=2, ensure_ascii=False).splitlines():
                    self.p("  %s%s" % (" " * 24, self.dim(ln)))
        self.p("  " + rule)
        for w in _unique(plan.warnings):
            self.p("  %s %s" % (self.st(self.c.g("warn"), "amber"), w))
        self.p("  Nothing has been written yet.   Plan id %s" % self.bold(plan.plan_id))

    def show_api_calls(self, plan: Any) -> None:
        calls = plan.api_calls()
        self.p()
        self.p("  %s  %s" % (self.bold("API calls"), self.dim("in order, secrets masked; "
                                                           "POST /web_api/<command>")))
        for i, call in enumerate(calls, 1):
            self.p("  %d. %s" % (i, self.bold(str(call.get("command")))))
            for ln in json.dumps(call.get("payload") or {}, indent=2, ensure_ascii=False).splitlines():
                self.p("     " + ln)
        self.p()

    def approve(self, plan: Any, *, use_flag: bool = True) -> bool:
        """Typed ``APPROVE`` (case-sensitive), ``D`` shows the API calls, ``N`` cancels;
        ``--approve <plan id>`` approves without a prompt when it equals the plan id."""
        verb = "publish and install" if any(st.kind == "install" for st in plan.steps) else "publish"
        given = self.arg("approve") if use_flag else None
        if given:
            value = str(given).strip().lower()
            if value != plan.plan_id:
                raise ApprovalError(
                    "--approve does not match this plan",
                    why="The plan shown above is %s; --approve was %s." % (
                        plan.plan_id, _redact.redact(str(given))[:24]),
                    fix=["Review the plan, then pass --approve %s" % plan.plan_id,
                         "Or leave --approve out and type APPROVE when asked"],
                    state="Nothing was changed.")
            self._given("Approved with --approve", plan.plan_id)
            self.approved_id = value
            self.log.info("cli", "plan approved with --approve", plan_id=plan.plan_id)
            return True
        prompt = "  %s Type %s to %s, D to see the API calls, N to cancel: " % (
            self.st("?", "blue"), self.bold("APPROVE"), verb)
        for _ in range(6):
            try:
                answer = self.c.input(prompt).strip()
            except EOFError:
                self.p()
                return False
            if answer == "APPROVE":
                self.approved_id = plan.plan_id
                self.log.info("cli", "plan approved (typed APPROVE)", plan_id=plan.plan_id)
                return True
            if answer in ("D", "d"):
                self.show_api_calls(plan)
                continue
            if answer.lower() in ("n", "no", "q", "quit", "cancel"):
                return False
            if answer.upper() == "APPROVE":
                msg = "Type APPROVE in capital letters to go ahead."
            else:
                msg = "Type APPROVE to go ahead, D for the API calls or N to cancel."
            self.p("    %s %s" % (self.st(self.c.g("warn"), "amber"), msg))
        return False

    def apply(self, plan: Any) -> Any:
        s = self.open()
        self.stage = "apply plan %s" % plan.plan_id
        progress = _Progress(self, plan)
        res = s.apply(self.approved_id or plan.plan_id, progress_cb=progress)
        self._clear_live()
        notices = list(getattr(res, "notices", None) or [])
        whats = [str(n.get("what") or "").rstrip(".") for n in notices]
        for w in _unique(res.warnings):
            if w in (plan.warnings or []) or any(x and w.startswith(x) for x in whats):
                continue
            self.p("  %s %s" % (self.st(self.c.g("warn"), "amber"), w))
        for n in notices:
            self.render_error(_NoticeError(n), header=n.get("what"), badge="YOU DO THIS")
        if not res.ok:
            failed = next((st for st in res.steps if st.status == "failed"), None)
            header = ("%s on %s" % (failed.command or failed.id, plan.gateway) if failed
                      else "apply plan %s" % plan.plan_id)
            err = res.error or AiguardError(res.message or "The plan was not applied",
                                            state=res.message or None)
            self.render_error(err, header=header)
            raise _Stop(EXIT_ERROR)
        return res

    def enforcement(self, provider: str) -> bool:
        s = self.open()
        self.stage = "enforcement check"
        r = s.confirm_enforcement(provider=provider)
        gw = s.gateway.name if s.gateway is not None else "the gateway"
        check = s.enforcement or {}
        if check.get("confirmed"):
            self.line("ok", "Enforcement check", "%s blocked the test prompt (inj-override)" % gw,
                      r.evidence or "")
            return True
        self.line("fail", "Enforcement check",
                  "inj-override was stopped, but not provably by the gateway"
                  if r.verdict == "BLOCKED" else
                  "inj-override was %s, expected BLOCKED" % r.verdict, r.evidence or "")
        for reason in check.get("diagnosis") or []:
            self.p("    %s %s" % (self.dim(self.c.g("pipe")), reason))
        return False

    def apply_command(self, plan_id: str) -> str:
        parts = ["aiguard"]
        home = getattr(self.args, "home", None)   # a global option (SUPPRESS default)
        if home:
            parts += ["--home", str(home)]
        parts += ["apply", "--plan-id", plan_id]
        for flag in ("server", "port", "domain", "gateway", "ca_file", "server_name", "api_key_env",
                     "user", "password_env", "profile_name", "rule_name", "track", "scope",
                     "package", "project_id", "lakera_key_env", "provider", "provider_key_env",
                     "outbound_ca", "local_ip"):
            value = getattr(self.args, flag, None)
            if value is None or (flag == "provider" and value == "openai"):
                continue
            parts += ["--" + flag.replace("_", "-"), str(value)]
        if self.arg("moderation") is True:
            parts.append("--moderation")
        elif self.arg("moderation") is False:
            parts.append("--no-moderation")
        if self.arg("no_install"):
            parts.append("--no-install")
        return " ".join(shlex.quote(p) for p in parts)
