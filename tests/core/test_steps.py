"""Fix steps with words for the command line and for the web console (aiguard/steps.py)."""
from __future__ import annotations

import copy
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from aiguard import redact  # noqa: E402
from aiguard.errors import AiguardError, PlanError  # noqa: E402
from aiguard.preflight import CheckResult  # noqa: E402
from aiguard.steps import OUTBOUND_CA, Step, web_form, with_fixes  # noqa: E402
from aiguard.templates import load_template, validate_template  # noqa: E402

SECRET = "not-a-real-secret-0123456789"


def test_a_step_is_the_command_line_text():
    step = Step("Run aiguard trust-ca on {host}", web="Press the button on {host}",
                action=OUTBOUND_CA)
    assert step == "Run aiguard trust-ca on this computer"
    assert step.web == "Press the button on this server"
    assert json.dumps([step]) == '["Run aiguard trust-ca on this computer"]'
    assert "%s" % step == str(step) and type(str(step)) is str
    assert Step("Check {host}").web == "Check this server"
    assert web_form("plain") == "plain"


def test_a_step_survives_the_way_to_a_front_end():
    step = Step("cli", web="web", action=OUTBOUND_CA)
    error = PlanError("x", fix=[step, "plain"])
    copies = [error.to_dict()["fix"][0], redact.redact_obj({"a": [step]})["a"][0],
              copy.deepcopy(step), AiguardError("y", fix=error.fix).fix[0],
              CheckResult(id="a", title="a", status="warn", blocking=False, detail="",
                          fix=[step]).to_dict()["fix"][0]]
    assert [(c, c.web, c.action) for c in copies] == [("cli", "web", OUTBOUND_CA)] * len(copies)


def test_both_texts_are_redacted():
    redact.register_secret(SECRET, owner="test_steps")
    try:
        step = redact.redact(Step("cli " + SECRET, web="web " + SECRET))
    finally:
        redact.forget_secret(SECRET, owner="test_steps")
    assert SECRET not in step and SECRET not in step.web
    assert step.startswith("cli ") and step.web.startswith("web ")


def test_fixes_in_one_line():
    line = with_fixes("It failed.", [Step("aiguard plan", web="Open Configure"),
                                     Step("CLI only", web=""), "Try again"])
    assert line == "It failed. Fix: aiguard plan; CLI only; Try again"
    assert line.web == "It failed. Fix: Open Configure; Try again"
    assert with_fixes("It failed.", []) == "It failed."


@pytest.mark.parametrize("item, ok", [
    ("Rename it", True), ({"text": "--rule-name", "web": "Threat rule name"}, True),
    ({"text": "no web"}, False), ({"text": "a", "web": 1}, False), (7, False)])
def test_template_conflict_fix_items(item, ok):
    tpl = copy.deepcopy(load_template("ai-agent-security"))
    next(s for s in tpl["steps"] if s["id"] == "rule")["conflict_fix"] = [item]
    if ok:
        validate_template(tpl)
        return
    with pytest.raises(PlanError) as ei:
        validate_template(tpl)
    assert "conflict_fix" in ei.value.what
