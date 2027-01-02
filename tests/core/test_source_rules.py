"""Rules for every Python file of the kit: standard library only, Python 3.8 syntax, and nothing
that turns certificate checks off or runs text as code. The files are found by a walk over the
package, so a new module is covered without a list to keep."""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

import pytest

AIGUARD_DIR = Path(__file__).resolve().parents[2] / "aiguard"
FILES = sorted(AIGUARD_DIR.rglob("*.py"))

#: Python 3.10 and later have the list of their own modules; older ones check the rest.
STDLIB = frozenset(getattr(sys, "stdlib_module_names", ()))

#: What may not be in a source file. An exception names the file and the reason.
BANNED = re.compile(r"verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False|"
                    r"_create_unverified_context|\beval\s*\(|\bexec\s*\(|\bsubprocess\b|"
                    r"os\.system|\bpickle\b|shell\s*=\s*True")


def violations(src: str, name: str = "x.py") -> list:
    """What ``src`` breaks, in words."""
    found = ["uses %s" % m for m in BANNED.findall(src)]
    for node in ast.walk(ast.parse(src, filename=name, feature_version=(3, 8))):
        if isinstance(node, ast.Import):
            roots = [alias.name.split(".")[0] for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            roots = [(node.module or "").split(".")[0]]
        else:
            continue
        found += ["imports %s" % root for root in roots
                  if STDLIB and root not in STDLIB | {"__future__"}]
    return found


def test_the_walk_finds_the_package():
    names = {path.relative_to(AIGUARD_DIR).as_posix() for path in FILES}
    assert {"probe.py", "lakera.py", "planning/apply.py", "cli/commands/policy.py"} <= names
    assert len(names) > 50


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.relative_to(AIGUARD_DIR).as_posix())
def test_module_follows_the_rules(path):
    assert violations(path.read_text(encoding="utf-8"), path.name) == []


@pytest.mark.parametrize("src", [
    "ctx.check_hostname = False", "ctx.verify_mode = ssl.CERT_NONE", "eval(text)",
    pytest.param("import requests", marks=pytest.mark.skipif(not STDLIB, reason="no module list")),
    pytest.param("from requests import get",
                 marks=pytest.mark.skipif(not STDLIB, reason="no module list")),
])
def test_the_rules_find_a_violation(src):
    assert violations(src)
