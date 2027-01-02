"""Show the gateways and pick one."""

from __future__ import annotations

from typing import Any, Optional, Sequence, Tuple

from .. import envdefaults as _envdefaults
from ..errors import AiguardError


class _Gateways(object):
    """Part of ``_Run``: the gateway."""

    def _ai_cell(self, gw: Any) -> Tuple[str, Optional[str]]:
        on = gw.blade("ai_security")
        if on is True:
            return "%s on" % self.c.g("ok"), "green"
        if on is False:
            return "%s needs R82.20" % self.c.g("fail"), "red"
        vt = gw.version_tuple() if hasattr(gw, "version_tuple") else None
        if vt is not None and vt >= (82, 20):
            return "%s supported" % self.c.g("ok"), "green"
        return "unknown", "dim"

    def _https_cell(self, gw: Any) -> Tuple[str, Optional[str]]:
        on = gw.blade("https_inspection")
        if on is True:
            return "%s enabled" % self.c.g("ok"), "green"
        if on is False:
            return "%s disabled" % self.c.g("fail"), "red"
        return "not read yet", "dim"

    def show_gateways(self, gws: Sequence[Any], selected: Optional[str] = None) -> None:
        headers = ["NAME", "ADDRESS", "VERSION", "PACKAGE", "AI SECURITY", "HTTPS INSPECTION"]
        rows = []
        for g in gws:
            ai, ai_style = self._ai_cell(g)
            https, https_style = self._https_cell(g)
            name = g.name + (" (cluster)" if getattr(g, "is_cluster", False) else "")
            rows.append(([name, g.ipv4 or "-", g.release or g.version or "?",
                          g.policy_package or "-", ai, https],
                         [None, None, None, None, ai_style, https_style], g.name))
        widths = [max([len(h)] + [len(r[0][i]) for r in rows]) for i, h in enumerate(headers)]
        self.p("    " + self.dim("  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip()))
        for cells, styles, name in rows:
            parts = []
            for i, cell in enumerate(cells):
                text = cell.ljust(widths[i]) if i < len(cells) - 1 else cell
                if i == 0 and name == selected:
                    text = self.bold(text)
                elif styles[i]:
                    text = self.st(text, styles[i])
                parts.append(text)
            mark = self.st(self.c.g("pick"), "magenta") if name == selected else " "
            self.p("  %s %s" % (mark, "  ".join(parts)))

    def _gateway_summary(self, gw: Any) -> str:
        dot = " %s " % self.c.g("dot")
        bits = [gw.release or gw.version or "version unknown"]
        if gw.ipv4:
            bits.append(gw.ipv4)
        https = gw.blade("https_inspection")
        bits.append("HTTPS Inspection %s" % ({True: "on", False: "off"}.get(https, "unknown")))
        mode = getattr(gw, "threat_prevention_mode", None)
        if mode:
            bits.append("Threat Prevention %s" % mode)
        if gw.policy_package:
            bits.append("package %s" % gw.policy_package)
        return dot.join(bits)

    def pick_gateway(self, *, wizard: bool = False, quiet: bool = False) -> Any:
        s = self.open()
        self.stage = "discover gateways"
        gws = list(s.discover())
        if not gws:
            raise AiguardError(
                "No gateways were found", code="cli.no_gateways",
                why="The management server (this domain) lists no security gateways or clusters.",
                fix=["On a Multi-Domain Server, connect to the domain that manages the gateway "
                     "(--domain NAME)",
                     "Check that this administrator may read gateways and servers"],
                state="Nothing was changed.")
        names = [g.name for g in gws]
        last_gw = self.state.last().get("gateway")
        wanted = self.arg("gateway")
        env_gw = self.env.gateway if not wanted else None
        if env_gw and env_gw not in names:
            self.line("warn", "Gateway", "%s is not on this server" % env_gw,
                      "%s ignored" % _envdefaults.ENV_GATEWAY)
            env_gw = None
        if wizard:
            default = wanted or env_gw or (last_gw if last_gw in names else names[0])
            self.show_gateways(gws, selected=default)
            name = self.ask_choice("Target gateway", names, default=default, given=wanted)
        elif wanted:
            name = wanted
        elif env_gw:
            name = env_gw
        elif last_gw in names:
            name = last_gw
        elif len(names) == 1:
            name = names[0]
        elif self.c.interactive:
            self.show_gateways(gws)
            name = self.ask_choice("Target gateway", names, default=names[0])
        else:
            raise AiguardError(
                "More than one gateway: say which one", code="cli.gateway_needed",
                why="This management server has %d gateways: %s." % (len(names), ", ".join(names)),
                fix=["Pass --gateway <name>"], state="Nothing was changed.")
        self.stage = "read gateway %s" % name
        gw = s.select_gateway(name)
        if not quiet:
            self.line("ok", "Gateway", gw.name, self._gateway_summary(gw))
        return gw
