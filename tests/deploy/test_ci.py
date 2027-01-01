"""The workflow, the lock files and the list of accepted security problems fit together.

actionlint checks the workflow in CI. These tests need nothing but PyYAML, and hold what
no linter knows: what must pass before an image is published.
"""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
SHA_WITH_VERSION = re.compile(r"[\w.-]+(/[\w.-]+)+@[0-9a-f]{40}  # v\d+\.\d+\.\d+")


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def workflow():
    return yaml.safe_load(read(".github/workflows/ci.yml"))


@pytest.fixture(scope="module")
def lock():
    spec = importlib.util.spec_from_file_location("lock_requirements", str(ROOT / "scripts" / "lock_requirements.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# The workflow
# ---------------------------------------------------------------------------


def test_there_is_one_workflow():
    assert [path.name for path in WORKFLOWS] == ["ci.yml"]


def test_one_check_stands_for_every_job(workflow):
    jobs = workflow["jobs"]
    assert set(jobs["all-checks"]["needs"]) == set(jobs) - {"all-checks", "publish"}
    assert jobs["all-checks"]["if"] == "always()"  # a skipped check counts as passed on GitHub


def test_only_a_tested_commit_of_main_or_a_version_is_published(workflow):
    publish = workflow["jobs"]["publish"]
    assert publish["needs"] == "all-checks"
    assert publish["if"] == (
        "github.repository == 'alshawwaf/ai-guardrails-demo' && github.event_name == 'push' && "
        "(github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/v'))")
    triggers = workflow[True]  # YAML reads the key "on" as true
    assert triggers["push"] == {"branches": ["main"], "tags": ["v*"]}
    assert set(triggers) == {"push", "pull_request"}  # no manual run that skips the tests


def test_only_the_publish_job_may_write(workflow):
    assert workflow["permissions"] == {"contents": "read"}
    with_permissions = {name for name, job in workflow["jobs"].items() if "permissions" in job}
    assert with_permissions == {"publish"}
    assert workflow["jobs"]["publish"]["permissions"] == {"contents": "read", "packages": "write"}


def test_every_action_is_pinned_to_a_commit():
    for path in WORKFLOWS:
        used = re.findall(r"uses:\s*(.+)", path.read_text(encoding="utf-8"))
        assert used and [line for line in used if not SHA_WITH_VERSION.fullmatch(line.strip())] == []


def test_every_job_has_a_time_limit_and_keeps_no_token(workflow):
    for name, job in workflow["jobs"].items():
        assert job["timeout-minutes"] <= 60, name
        for step in job["steps"]:
            if step.get("uses", "").startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False, name


def test_expressions_are_well_formed(workflow):
    text = read(".github/workflows/ci.yml")
    expressions = re.findall(r"\$\{\{(.*?)\}\}", text)
    assert len(expressions) == text.count("${{") == text.count("}}")
    expressions += [item["if"] for job in workflow["jobs"].values() for item in [job, *job["steps"]] if "if" in item]
    for expression in expressions:
        code = re.sub(r"'[^']*'", "", expression)
        assert "'" not in code and '"' not in code, expression
        assert code.count("(") == code.count(")"), expression
        for name in re.findall(r"(?<![\w.])([a-z]\w*)\.", code):
            assert name in ("github", "matrix", "runner", "needs"), expression
    # Text from a pull request must never become part of a shell command.
    assert not [step["run"] for job in workflow["jobs"].values() for step in job["steps"] if "${{" in step.get("run", "")]


def test_the_browser_tests_run_and_the_whole_app_is_measured(workflow):
    step = next(step for step in workflow["jobs"]["app"]["steps"] if "--cov-fail-under" in step.get("run", ""))
    assert step["env"]["RUN_E2E"] == "1"
    for part in ("app", "guardrails", "secure_settings", "gateway_mode", "aiguard"):
        assert "--cov=%s " % part in step["run"]


@pytest.mark.parametrize("damage, message", [
    ("""
from playwright.sync_api import BrowserType, Error
def refuse(*args, **options):
    raise Error("this browser does not start")
BrowserType.launch = refuse
""", "this browser does not start"),
    ("import sys; sys.modules['playwright'] = None", "playwright"),
])
@pytest.mark.parametrize("module", ["test_pages.py", "test_logs.py"])
def test_browser_tests_that_cannot_run_are_a_failure(tmp_path, damage, message, module):
    """CI asks for them with RUN_E2E=1. A skip there would publish pages that nobody opened."""
    pytest.importorskip("playwright")
    (tmp_path / "damage.py").write_text(damage, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "-p", "damage", "tests/e2e/" + module],
        cwd=str(ROOT), env=dict(os.environ, RUN_E2E="1", PYTHONPATH=str(tmp_path)),
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=200)
    assert result.returncode not in (0, 5), result.stdout
    assert message in result.stdout + result.stderr
    assert " passed" not in result.stdout


def test_make_targets_and_scripts_of_the_workflow_exist(workflow):
    targets = set(re.findall(r"^([a-z-]+):", read("Makefile"), re.M))
    for job in workflow["jobs"].values():
        for command in (step.get("run", "") for step in job["steps"]):
            for line in re.findall(r"^make (.+)$", command, re.M):
                assert {word for word in line.split() if "=" not in word} <= targets
            for script in re.findall(r"scripts/\w+\.(?:py|sh)", command):
                assert (ROOT / script).is_file(), script


# ---------------------------------------------------------------------------
# The lock files
# ---------------------------------------------------------------------------


def test_every_package_is_locked_with_hashes(lock):
    for name in lock.LOCKS:
        text = read(name)
        entries = re.split(r"\n(?=[a-z0-9])", "\n" + "\n".join(
            line for line in text.splitlines() if line and not line.lstrip().startswith(("#", "--extra"))))[1:]
        assert len(entries) == len(lock.pins(text)) > 5, name
        assert [entry for entry in entries if "--hash=sha256:" not in entry] == [], name


def test_what_is_asked_for_is_locked(lock):
    def wanted(name):
        for line in read(name).splitlines():
            line = line.split("#")[0].strip()
            if line.startswith("-r "):
                yield from wanted(line[3:])
            elif line:
                yield re.match(r"[\w.-]+", line).group(0).lower()

    for name in lock.LOCKS:
        locked = {package for package, _ in lock.pins(read(name))}
        assert set(wanted(name.replace(".txt", ".in"))) <= locked, name


def test_the_image_gets_the_cpu_build_of_torch(lock):
    pins = lock.pins(read("requirements.txt"))
    assert pins["torch", ""].endswith("+cpu")
    assert not [name for name, _ in pins if name.startswith(("nvidia", "cuda", "triton"))]


def test_the_lock_files_agree(lock):
    """The torch layer and the tools must not change a version of the image."""
    image = {name: version for (name, _), version in lock.pins(read("requirements.txt")).items()}
    for other in ("requirements-torch.txt", "requirements-dev.txt"):
        for (name, marker), version in lock.pins(read(other)).items():
            # A package may need an older version on a Python older than the image's.
            if name in image and "<" not in marker:
                assert version == image[name], "%s in %s" % (name, other)


def test_the_index_of_torch_is_hidden_from_uv(lock):
    text = read("requirements.txt")
    assert lock.TORCH_INDEX in text
    assert lock.TORCH_INDEX not in lock.without_index(text)
    assert lock.pins(lock.without_index(text)) == lock.pins(text)


# ---------------------------------------------------------------------------
# Accepted security problems
# ---------------------------------------------------------------------------


def test_every_accepted_problem_has_a_reason_an_end_and_the_locked_version(lock):
    pins = lock.pins(read("requirements.txt"))
    entries = yaml.safe_load(read(".trivyignore.yaml"))["vulnerabilities"]
    assert entries
    for entry in entries:
        assert re.fullmatch(r"(CVE|GHSA)-[\w-]+", entry["id"])
        assert len(entry["statement"]) > 60 and entry["expired_at"], entry["id"]
        for package in entry["purls"]:
            name, version = re.fullmatch(r"pkg:pypi/([\w-]+)@(.+)", package).groups()
            assert pins[name, ""] == version, "%s no longer applies: remove it" % entry["id"]
