"""The smoke test of the image, against the real app, and the script that publishes."""

from __future__ import annotations

import importlib.util
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def smoke():
    spec = importlib.util.spec_from_file_location("smoke_test", str(ROOT / "scripts" / "smoke_test.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# scripts/smoke_test.py
# ---------------------------------------------------------------------------


@pytest.fixture
def address(app_module, client):
    from werkzeug.serving import make_server

    server = make_server("127.0.0.1", 0, app_module.app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % server.server_port
    server.shutdown()
    server.server_close()


def test_the_app_passes(smoke, address, admin_credentials):
    assert smoke.web_problems(address, **admin_credentials) == []


def test_a_sign_in_that_fails_is_found(smoke, address, admin_credentials):
    problems = smoke.web_problems(address, admin_credentials["email"], "fake-wrong-password")
    assert len(problems) == 1 and "Signing in does not work" in problems[0]


def test_an_image_without_the_scenario_library_is_found(smoke, address, admin_credentials, app_module, monkeypatch):
    from flask_login import login_required

    endpoint = next(rule.endpoint for rule in app_module.app.url_map.iter_rules() if rule.rule == "/api/triggers")
    monkeypatch.setitem(app_module.app.view_functions, endpoint, login_required(lambda: ("[]", 200)))
    assert "scenario library is empty" in smoke.web_problems(address, **admin_credentials)[0]


GOOD = {
    "user": 10001,
    "commands": [[0, "/sbin/docker-init -- ./scripts/entrypoint.sh"],
                 [10001, "/usr/local/bin/python /usr/local/bin/gunicorn --config scripts/gunicorn.conf.py app:app"]],
    "code_writable": [], "data_readonly": [], "torch": "2.0.0+cpu",
}


@pytest.mark.parametrize("change, message", [
    ({}, None),
    ({"user": 0}, "runs as root"),
    ({"commands": [[0, "gunicorn app:app"]]}, "runs as root"),
    ({"commands": [[10001, "python app.py"]]}, "not served by gunicorn"),
    ({"code_writable": ["/app"]}, "change its own code"),
    ({"data_readonly": ["/app/logs"]}, "cannot write its data: /app/logs"),
    ({"torch": "2.0.0+cu126"}, "not the CPU build"),
])
def test_problems_inside_the_container_are_found(smoke, change, message):
    problems = smoke.inside_problems(dict(GOOD, **change))
    assert len(problems) == (1 if message else 0)
    assert message is None or message in problems[0]


@pytest.mark.parametrize("exit_code, passes", [("0", True), ("137", False)])
def test_the_whole_test_runs_and_cleans_up(smoke, address, admin_credentials, monkeypatch, capsys, exit_code, passes):
    import json

    calls = []

    def docker(*args, check=True, env=None, timeout=300):
        calls.append(args)
        if args[0] == "port":
            return address[len("http://"):]
        if args[0] == "inspect":
            return "true" if "Running" in args[2] else exit_code
        return json.dumps(GOOD) if smoke.INSPECT in args else ""

    monkeypatch.setattr(smoke, "docker", docker)
    monkeypatch.setattr(smoke.Container, "log", lambda self: "log")
    monkeypatch.setattr(smoke.secrets, "token_urlsafe", lambda size: admin_credentials["password"])
    real = smoke.web_problems
    monkeypatch.setattr(smoke, "web_problems", lambda url, email, password: real(url, **admin_credentials))

    assert smoke.main(["image:test"]) == (0 if passes else 1)
    assert ("exit code 137" in capsys.readouterr().out) is not passes
    assert [call[:2] for call in calls[-2:]] == [("rm", "--force"), ("volume", "rm")]
    assert not [call for call in calls if admin_credentials["password"] in call]


# ---------------------------------------------------------------------------
# scripts/publish_image.sh
# ---------------------------------------------------------------------------

COMMIT, PUBLISHED = "a" * 40, "b" * 40
GH = r"""
case "$2" in
  */compare/main...*) echo "$ON_MAIN" ;;
  */compare/*) [ "$TO_PUBLISHED" != missing ] || exit 1; echo "$TO_PUBLISHED" ;;
esac
"""
DOCKER = r"""
if [ "$1" = buildx ]; then echo "$PUBLISHED"; else echo "docker $*" >> "$CALLS"; fi
"""


@pytest.fixture
def publish(shell):
    shell.program("gh", GH)
    shell.program("docker", DOCKER)

    def run(ref, on_main="identical", published=PUBLISHED, to_published="ahead"):
        result = shell.run(
            "bash", "scripts/publish_image.sh", "local:test", REGISTRY_IMAGE="registry.example/app",
            GITHUB_REPOSITORY="example/app", GITHUB_SHA=COMMIT, GITHUB_REF=ref,
            ON_MAIN=on_main, PUBLISHED=published, TO_PUBLISHED=to_published)
        pushed = [line.rsplit(":", 1)[1] for line in shell.recorded() if line.startswith("docker push")]
        return result, pushed

    return run


@pytest.mark.parametrize("case, tags", [
    (dict(ref="refs/heads/main"), [COMMIT, "latest"]),
    (dict(ref="refs/heads/main", published=""), [COMMIT, "latest"]),
    (dict(ref="refs/heads/main", on_main="behind"), [COMMIT, "latest"]),
    (dict(ref="refs/heads/main", to_published="missing"), [COMMIT, "latest"]),
    (dict(ref="refs/heads/main", on_main="behind", to_published="behind"), [COMMIT]),
    (dict(ref="refs/tags/v1.2.3", to_published="identical"), [COMMIT, "1.2.3", "latest"]),
    (dict(ref="refs/tags/v1.2.3", on_main="diverged"), [COMMIT, "1.2.3"]),
])
def test_an_image_gets_the_right_tags(publish, case, tags):
    result, pushed = publish(**case)
    assert result.returncode == 0, result.stderr
    assert pushed == tags


@pytest.mark.parametrize("ref", ["refs/heads/feature", "refs/pull/1/merge"])
def test_nothing_else_is_published(publish, ref):
    result, pushed = publish(ref)
    assert result.returncode != 0 and pushed == []
