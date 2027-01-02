"""The argument parser, and the refusal of flags that would carry a secret."""

from __future__ import annotations

import argparse
import ipaddress
import re
from typing import TYPE_CHECKING, Any, Callable, Optional, Sequence

from .. import __version__
from .. import probe as _probe
from .. import redact as _redact
from .. import scenes as _scenes
from .commands.demo import cmd_demo
from .commands.info import cmd_logs, cmd_status, cmd_version
from .commands.policy import cmd_apply, cmd_fix, cmd_plan, cmd_preflight, cmd_rollback, cmd_setup
from .commands.trust_ca import cmd_trust_ca

if TYPE_CHECKING:
    from .run import _Run

# Flags that would carry a secret. Refused before argparse sees them (argparse would
# echo the value in "unrecognized arguments: ...").
_SECRET_FLAG_RE = re.compile(
    r"^--?(?:api[-_]?key|apikey|key|password|passwd|pass|pw|secret|token|sid|"
    r"lakera[-_]?(?:api[-_]?)?key|guard[-_]?(?:api[-_]?)?key|provider[-_]?key|"
    r"(?:openai|anthropic|gemini|llm|ai)[-_]?(?:api[-_]?)?key)(?:=.*)?$",
    re.IGNORECASE)


class _UsageError(Exception):
    def __init__(self, message: str, usage: str = "") -> None:
        super().__init__(message)
        self.usage = usage


class _Parser(argparse.ArgumentParser):
    """No abbreviations (``--api-key`` must never match ``--api-key-env``) and errors
    raised instead of printed (the message is sanitised before display)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> None:  # type: ignore[override]
        raise _UsageError(message, self.format_usage())


def _port_type(value: str) -> int:
    try:
        port = int(str(value).strip())
    except ValueError:
        raise argparse.ArgumentTypeError("not a port number") from None
    if not 0 < port < 65536:
        raise argparse.ArgumentTypeError("a port is 1-65535")
    return port


def _ip_type(value: str) -> str:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        raise argparse.ArgumentTypeError("not an IP address") from None


def build_parser() -> argparse.ArgumentParser:
    """The ``aiguard`` argument parser (no flag takes a secret value)."""
    glob = _Parser(add_help=False, argument_default=argparse.SUPPRESS)
    glob.add_argument("--home", metavar="DIR",
                      help="where logs, reports and state live (default: $AIGUARD_HOME or "
                           "~/.aiguard)")
    glob.add_argument("--no-color", action="store_true", help="no colours")
    glob.add_argument("-v", "--verbose", action="store_true", help="show more detail")

    conn = _Parser(add_help=False)
    g = conn.add_argument_group("management server")
    g.add_argument("--server", metavar="ADDRESS",
                   help="management server (SMS/MDS) address (default: $AIGUARD_MGMT_SERVER, "
                        "else the last one)")
    g.add_argument("--port", type=_port_type, metavar="N",
                   help="web API port (default: $AIGUARD_MGMT_PORT, else 443)")
    g.add_argument("--server-type", choices=["sms", "mds"], type=str.lower,
                   help="SMS or MDS (asked by setup when not given; default $AIGUARD_MGMT_TYPE)")
    g.add_argument("--domain", metavar="NAME", help="MDS domain (default: $AIGUARD_MGMT_DOMAIN)")
    g.add_argument("--api-key-env", metavar="VAR",
                   help="read the Management API key from environment variable VAR")
    g.add_argument("--user", metavar="NAME", help="administrator name (password is asked, "
                                                  "hidden)")
    g.add_argument("--password-env", metavar="VAR",
                   help="read the password for --user from environment variable VAR")
    g.add_argument("--ca-file", metavar="PEM",
                   help="extra CA certificate(s) to trust: the management certificate / ICA, "
                        "and (unless --outbound-ca is given) the gateway's outbound CA "
                        "(default for the management connection: $AIGUARD_MGMT_CA_FILE)")
    g.add_argument("--server-name", metavar="NAME",
                   help="name in the management certificate when it differs from --server "
                        "(default: $AIGUARD_MGMT_SERVER_NAME)")
    g.add_argument("--gateway", metavar="NAME",
                   help="target gateway or cluster (default: $AIGUARD_GATEWAY)")

    planp = _Parser(add_help=False)
    p = planp.add_argument_group("demo policy")
    p.add_argument("--profile-name", metavar="NAME", help="threat profile (default AIGuard-Demo)")
    p.add_argument("--rule-name", metavar="NAME", help="threat rule (default \"AI Guard Demo\")")
    p.add_argument("--track", metavar="TRACK", help="rule track (default Log)")
    p.add_argument("--scope", metavar="SCOPE",
                   help="protected scope: client (this computer only, default), any, or an "
                        "existing object name")
    p.add_argument("--package", metavar="NAME", help="policy package (default: the gateway's)")
    p.add_argument("--moderation", dest="moderation", action="store_const", const=True,
                   default=None, help="also turn on content moderation on the gateway")
    p.add_argument("--no-moderation", dest="moderation", action="store_const", const=False,
                   help="no content moderation")
    p.add_argument("--project-id", metavar="ID", help="AI Guardrails project ID")
    p.add_argument("--lakera-key-env", metavar="VAR",
                   help="read the AI Agent Security (Guard) API key from environment variable "
                        "VAR")
    p.add_argument("--no-install", action="store_true",
                   help="publish only, do not install the policy")

    provp = _Parser(add_help=False)
    v = provp.add_argument_group("AI provider")
    v.add_argument("--provider", choices=sorted(_probe.PROVIDERS), type=str.lower,
                   default="openai", help="AI developer API to send prompts to (default openai)")
    v.add_argument("--provider-key-env", metavar="VAR",
                   help="read the provider API key from environment variable VAR (default: "
                        "the provider's usual variable, e.g. OPENAI_API_KEY; else a dummy key)")
    v.add_argument("--model", metavar="MODEL", help="model (default: the provider's small model)")
    v.add_argument("--outbound-ca", metavar="PEM",
                   help="the gateway's outbound CA, for the provider connections")
    v.add_argument("--local-ip", type=_ip_type, metavar="IP",
                   help="this computer's IP address as the gateway sees it (behind NAT or in "
                        "Docker); default: $AIGUARD_LOCAL_IP, else detected")

    parser = _Parser(
        prog="aiguard", parents=[glob],
        description="AI Guard Demo Kit: set up and show Check Point AI Agent Security on a "
                    "gateway.",
        epilog="Secrets are never taken from the command line: use the hidden prompts or the "
               "*-env VAR options.")
    parser.add_argument("--version", action="version",
                        version="aiguard %s (AI Guard Demo Kit)" % __version__)
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    def add(name: str, text: str, parents: Sequence[argparse.ArgumentParser],
            func: Callable[["_Run"], int]) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=text, description=text, parents=[glob] + list(parents))
        sp.set_defaults(func=func)
        return sp

    sp = add("setup", "guided setup: connect, preflight, build and install the demo policy",
             [conn, planp, provp], cmd_setup)
    sp.add_argument("--approve", metavar="PLAN_ID",
                    help="approve this plan id without the typed APPROVE prompt")
    sp.add_argument("--continue-anyway", action="store_true",
                    help="go on after a blocking preflight result")
    sp.add_argument("--skip-enforcement", action="store_true",
                    help="do not send the test prompt after install")

    add("preflight", "check the management server, gateway and traffic path (read-only)",
        [conn, provp], cmd_preflight)

    add("plan", "show the change the demo needs (read-only)", [conn, planp, provp], cmd_plan)

    sp = add("apply", "apply a reviewed plan (asks for typed APPROVE)", [conn, planp, provp],
             cmd_apply)
    sp.add_argument("--plan-id", metavar="PLAN_ID", help="the plan id you reviewed")
    sp.add_argument("--approve", metavar="PLAN_ID",
                    help="approve this plan id without the typed APPROVE prompt")
    sp.add_argument("--skip-enforcement", action="store_true",
                    help="do not send the test prompt after install")

    sp = add("demo", "send demo prompts through the gateway and show what it does",
             [conn, provp], cmd_demo)
    sp.add_argument("--guided", action="store_true", help="presenter mode: scenes with say: lines")
    sp.add_argument("--scene", metavar="SCENE",
                    help="one scene: %s (or its number)" % ", ".join(_scenes.scene_ids()))
    sp.add_argument("--prompt", metavar="TEXT", help="send your own prompt")
    sp.add_argument("--expect", choices=["block", "allow"], type=str.lower,
                    help="what --prompt should do (default block)")
    sp.add_argument("--json", metavar="FILE", help="also write the results as JSON")
    sp.add_argument("--no-pause", action="store_true", help="do not wait for Enter between scenes")
    sp.add_argument("--no-logs", action="store_true",
                    help="do not match the results to gateway logs")
    sp.add_argument("--skip-tls-check", action="store_true",
                    help="run even when the provider traffic is not inspected")

    sp = add("rollback", "undo what setup/apply/fix changed", [conn], cmd_rollback)
    sp.add_argument("rollback_id", nargs="?", metavar="ID", help="rollback id (default: latest)")
    sp.add_argument("--no-install", action="store_true", help="publish only, do not install")
    sp.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    sp = add("logs", "show the latest run log (secrets are never in it)", [], cmd_logs)
    sp.add_argument("--last", action="store_true", help="the latest log (default)")
    sp.add_argument("--path", action="store_true", help="print only the log path")
    sp.add_argument("--errors", action="store_true", help="only warnings, errors and hints")
    sp.add_argument("--json", action="store_true", help="structured records (JSON lines)")
    sp.add_argument("-n", "--lines", type=int, metavar="N", help="how many lines")

    sp = add("fix", "fix a preflight problem (asks for typed APPROVE)", [conn, provp], cmd_fix)
    sp.add_argument("target", choices=["https-inspection"], help="what to fix")
    sp.add_argument("--add-rule", action="store_true",
                    help="also add an Inspect rule for this computer at the top of the HTTPS "
                         "Inspection policy")
    sp.add_argument("--approve", metavar="PLAN_ID",
                    help="approve this plan id without the typed APPROVE prompt")

    sp = add("trust-ca", "export the gateway's outbound CA and show how to trust it",
             [conn], cmd_trust_ca)
    sp.add_argument("--export", metavar="FILE",
                    help="where to write the PEM (default <home>/outbound-ca.pem)")
    sp.add_argument("--from-file", metavar="FILE",
                    help="use this certificate file instead of asking the management server")
    sp.add_argument("--os", dest="target_os", choices=["auto", "windows", "macos", "linux", "all"],
                    default="auto", help="which commands to show (default: this computer)")
    sp.add_argument("--force", action="store_true", help="overwrite --export FILE")

    sp = add("status", "what the kit knows: last server, rollback points, logs", [conn],
             cmd_status)
    sp.add_argument("--connect", action="store_true",
                    help="also connect and read the gateway state")

    add("version", "print the version", [], cmd_version)
    return parser


def _secret_flag(argv: Sequence[str]) -> Optional[str]:
    """The first flag that would carry a secret (its value is registered for redaction)."""
    for i, token in enumerate(argv):
        if token == "--":
            break
        if _SECRET_FLAG_RE.match(token):
            if "=" in token:
                _redact.register_secret(token.split("=", 1)[1])
            elif i + 1 < len(argv):
                _redact.register_secret(argv[i + 1])
            return token.split("=", 1)[0]
    return None


def _safe_usage_message(message: str) -> str:
    """argparse errors echo values ("unrecognized arguments: --x VALUE"); keep only the
    option names so a mistyped secret is never printed."""
    m = re.match(r"^(unrecognized arguments:)\s*(.*)$", message, re.S)
    if m:
        kept = [t if t.startswith("-") and len(t) <= 40 else "…" for t in m.group(2).split()]
        return "%s %s" % (m.group(1), " ".join(kept))
    return _redact.redact(message)[:300]
