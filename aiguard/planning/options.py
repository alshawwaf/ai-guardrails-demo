"""Read and check the names and choices the user gave for a plan."""

from __future__ import annotations

from typing import Any, Dict

from ..errors import PlanError
from ..steps import Step
from .common import _short
from .model import THREAT_TRACKS, PlanOptions

# Where the web console asks for the names these options set.
_NAME_FIELDS = {"--profile-name": "Threat profile name", "--rule-name": "Threat rule name"}


def _rename_step(flag: str) -> Step:
    return Step("Choose another name: %s <name>" % flag,
                web='Choose another "%s" on Configure' % _NAME_FIELDS[flag])


def _clean_name(value: Any, what: str, flag: str) -> str:
    text = str(value or "").strip()
    if not text or len(text) > 128 or any(ord(c) < 32 for c in text):
        raise PlanError("'%s' is not a valid %s" % (_short(text, 40), what),
                        code="plan.bad_option",
                        why="Names must be 1 to 128 printable characters.",
                        fix=[_rename_step(flag)],
                        state="Nothing was changed.")
    return text


def _clean_track(value: Any) -> str:
    text = str(value or "").strip()
    for t in THREAT_TRACKS:
        if t.lower() == text.lower():
            return t
    raise PlanError("Unknown track '%s'" % _short(text, 40), code="plan.bad_option",
                    why="Threat Prevention rules accept these tracks: %s." % ", ".join(THREAT_TRACKS),
                    fix=["Use one of: %s" % ", ".join(THREAT_TRACKS)],
                    state="Nothing was changed.")


def _option(options: PlanOptions, tpl_vars: Dict[str, Any], name: str) -> Any:
    """An option the user changed wins; otherwise the template's default; otherwise the
    option's default (so a lab can rename things in its template file)."""
    value = getattr(options, name)
    default = PlanOptions.__dataclass_fields__[name].default
    if value != default:
        return value
    if tpl_vars.get(name) not in (None, ""):
        return tpl_vars[name]
    return value


def _options_dict(options: PlanOptions) -> Dict[str, Any]:
    return {k: getattr(options, k) for k in PlanOptions.__dataclass_fields__}
