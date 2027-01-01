"""The packaging keeps the promises other parts rely on.

scripts/check_deploy_config.py holds the rules for the Docker, Compose and nginx files;
CI also runs it on what Docker Compose resolves. The tests here run the same rules
without Docker, and check what the script does not cover: the settings template, the
ignore rules of git, and line endings.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytest.importorskip("yaml", reason="scripts/check_deploy_config.py needs PyYAML")

from guardrails.settings.registry import SETTINGS  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

# Read by the app through a name in a variable, so the search below cannot see them.
READ_INDIRECTLY = {
    "SETTINGS_ENCRYPTION_KEY",
    "AIGUARD_MGMT_FINGERPRINT_SHA1",
    "GROQ_API_KEY",
    "MISTRAL_API_KEY",
    "TOGETHER_API_KEY",
    "FIREWORKS_API_KEY",
    "COHERE_API_KEY",
    "PERPLEXITY_API_KEY",
}
# Read from the terminal, set by the build or by a library: not settings a user chooses.
NOT_SETTINGS = {"NO_COLOR", "TERM", "APP_VERSION", "AIGUARD_KEY", "WERKZEUG_RUN_MAIN", "HF_HUB_CACHE", "XDG_CACHE_HOME"}
COMPOSE_ONLY = {"APP_BIND", "APP_TAG", "VOLUME_PREFIX", "REDIS_PASSWORD", "COMPOSE_FILE"}
# The template shows another value than the code, on purpose.
DIFFERENT_DEFAULT = {
    "OLLAMA_API_URL": "the template shows the default inside a container",
    "OLLAMA_TIMEOUT": "the template shows the default of Docker Compose",
    "HF_HOME": "the code names the folder in the container",
}


@pytest.fixture(scope="module")
def checker():
    spec = importlib.util.spec_from_file_location("check_deploy_config", str(ROOT / "scripts" / "check_deploy_config.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def test_the_repository_follows_every_rule(checker):
    assert checker.repository_problems() == []


def test_the_rules_catch_the_known_mistakes(checker):
    assert checker.self_test() == []


# ---------------------------------------------------------------------------
# .env.example
# ---------------------------------------------------------------------------


def template_settings():
    """{name: (value, active)} from .env.example."""
    found = {}
    for line in read(".env.example").splitlines():
        match = re.match(r"^(#?)([A-Z][A-Z0-9_]+)=(.*)$", line)
        if match:
            assert match.group(2) not in found, "%s is listed twice" % match.group(2)
            found[match.group(2)] = (match.group(3), not match.group(1))
    return found


def source_files():
    yield from (ROOT / name for name in ("app.py", "secure_settings.py", "scripts/backup.py", "scripts/gunicorn.conf.py"))
    for package in ("guardrails", "gateway_mode", "aiguard"):
        yield from (ROOT / package).rglob("*.py")


def settings_in_code():
    """{name: default as text, or None} for every environment variable the code reads by name."""
    call = re.compile(
        r"(?:environ\.get|\w*env\w*|_setting|_whole_number)\(\s*[\"']([A-Z][A-Z0-9_]+)[\"']"
        r"(?:,\s*(?:[\"']([^\"']*)[\"']|(\d+))\s*[,)])?"
    )
    constant = re.compile(r"^\w*ENV\w*\s*=\s*[\"']([A-Z][A-Z0-9_]+)[\"']", re.M)
    found = {}
    for path in source_files():
        text = path.read_text(encoding="utf-8")
        for name, quoted, number in call.findall(text):
            found[name] = found.get(name) or quoted or number or None
        for name in constant.findall(text):
            found.setdefault(name, None)
    for setting in SETTINGS:  # the table of the Settings page names its variables itself
        for name in setting.environment_names:
            found[name] = found.get(name) or setting.default or None
    return found


def test_the_template_lists_every_setting_the_code_reads():
    missing = set(settings_in_code()) - set(template_settings()) - NOT_SETTINGS
    assert not missing, "add these to .env.example with one line of explanation: %s" % sorted(missing)


def test_the_template_lists_nothing_that_has_no_effect():
    known = set(settings_in_code()) | READ_INDIRECTLY | COMPOSE_ONLY
    unknown = set(template_settings()) - known
    assert not unknown, "nothing reads these: %s" % sorted(unknown)


def test_the_template_shows_the_real_defaults():
    template = template_settings()
    wrong = {
        name: (template[name][0], default)
        for name, default in settings_in_code().items()
        if default and name in template and name not in DIFFERENT_DEFAULT and template[name][0] != default
    }
    assert not wrong, "(template, code): %s" % wrong


def test_compose_uses_the_defaults_of_the_template():
    import yaml

    template = template_settings()
    environment = yaml.safe_load(read("docker-compose.yml"))["services"]["web"]["environment"]
    defaults = {name: re.fullmatch(r"\$\{%s:-(.*)\}" % name, value) for name, value in environment.items()}
    found = {name: match.group(1) for name, match in defaults.items() if match and name != "TRUSTED_PROXY_HOPS"}
    # An older .env may hold these with no value, and the app would then use the empty text.
    assert {"OPENAI_API_URL", "AZURE_OPENAI_DEPLOYMENT", "OLLAMA_MODEL", "DEFAULT_LLM_PROVIDER",
            "DEFAULT_LLM_MODEL", "OLLAMA_TIMEOUT"} <= set(found)
    assert {name: template[name][0] for name in found} == found


def test_the_backup_container_gets_what_its_scripts_read():
    """It does not read .env, so a setting the scripts use must be listed for it."""
    import yaml

    environment = yaml.safe_load(read("docker-compose.yml"))["services"]["backup"]["environment"]
    code = read("scripts/backup.py") + read("scripts/restore.py")
    used = set(re.findall(r"""(?:_setting|environ\.get)\(["']([A-Z_]+)["']""", code))
    assert {"DATABASE_URL", "SETTINGS_ENCRYPTION_KEY"} <= used
    assert used - set(environment) == {"APP_VERSION"}, "the image itself sets APP_VERSION"


def test_the_address_of_the_port_has_one_default():
    assert template_settings()["APP_BIND"][0] == "127.0.0.1"
    for name in ("docker-compose.override.yml", "docker-compose.dev.yml"):
        assert "${APP_BIND:-127.0.0.1}:" in read(name)


def test_the_development_container_does_not_read_env_a_second_time(tmp_path):
    """/src holds the .env of the host, which the container's user may not be allowed to read."""
    import os
    import sys

    import yaml

    environment = yaml.safe_load(read("docker-compose.dev.yml"))["services"]["web"]["environment"]
    switch = {name: value for name, value in environment.items() if "DOTENV" in name}
    (tmp_path / ".env").write_text("FROM_THE_FILE=1\n")
    code = "import dotenv, os; dotenv.load_dotenv('.env'); print(os.getenv('FROM_THE_FILE'))"
    own = {name: value for name, value in os.environ.items() if "DOTENV" not in name}  # the test suite sets it too
    answer = subprocess.run([sys.executable, "-c", code], cwd=str(tmp_path), env=dict(own, **switch),
                            capture_output=True, text=True, check=True)
    assert answer.stdout.strip() == "None"


@pytest.mark.skipif(shutil.which("ruff") is None and importlib.util.find_spec("ruff") is None, reason="ruff is not installed")
@pytest.mark.parametrize("name", ["aiguard/zz.py", "gateway_mode/zz.py", "scripts/zz.py", "tests/core/zz.py",
                                  "tests/test_gateway_web.py", "guardrails/zz.py"])
def test_ruff_reports_an_unknown_name_everywhere(name):
    import sys

    found = subprocess.run([sys.executable, "-m", "ruff", "check", "--no-cache", "--stdin-filename", name, "-"],
                           input="def value():\n    return unknown_name\n", cwd=str(ROOT), capture_output=True, text=True)
    assert "F821" in found.stdout, found.stdout + found.stderr


def test_every_compose_file_waits_equally_long_for_ollama():
    import yaml

    waits = {yaml.safe_load(read(name))["services"]["web"]["environment"]["OLLAMA_TIMEOUT"]
             for name in ("docker-compose.yml", "docker-compose.dev.yml")}
    assert waits == {"${OLLAMA_TIMEOUT:-300}"}


def test_active_lines_of_the_template_hold_no_secret_and_break_nothing():
    active = {name: value for name, (value, on) in template_settings().items() if on}
    filled = {name for name, value in active.items() if value}
    assert filled == {"DEFAULT_ADMIN_EMAIL"}
    # An empty value must mean "not set" for every line that is active.
    for name in set(active) - filled:
        assert name.endswith(("_KEY", "_PASSWORD", "_PROJECT_ID", "_ENDPOINT")), name


def test_the_template_explains_every_setting():
    lines = read(".env.example").splitlines()
    for number, line in enumerate(lines):
        if re.match(r"^#?[A-Z][A-Z0-9_]+=", line):
            above = number
            while re.match(r"^#?[A-Z][A-Z0-9_]+=", lines[above]):
                above -= 1
            assert re.match(r"^# +\S", lines[above]), "no explanation above %r" % line


# ---------------------------------------------------------------------------
# git and line endings
# ---------------------------------------------------------------------------


def git(*args):
    return subprocess.run(["git", *args], cwd=str(ROOT), capture_output=True, text=True)


needs_git = pytest.mark.skipif(
    shutil.which("git") is None or not (ROOT / ".git").exists(), reason="not a git checkout"
)


@needs_git
@pytest.mark.parametrize("path", [
    "guardrails/scenarios/library.json", "guardrails/samples/files/01-code-help.json", "guardrails/runs/store.py",
    "static/vendor/chart.umd.js", ".env.example", "certs/README.md",
])
def test_git_keeps_files_that_belong_to_the_app(path):
    assert git("check-ignore", "-q", "--no-index", path).returncode == 1, "%s is ignored" % path


@needs_git
def test_git_has_every_file_of_the_package(checker):
    tracked = set(git("ls-files", "guardrails").stdout.split())
    assert set(checker.package_files()) <= tracked


def test_the_lab_scripts_turn_gateway_mode_on():
    assert "set_env GATEWAY_MODE_ENABLED true" in read("scripts/lab_install.sh")
    assert "-e GATEWAY_MODE_ENABLED=true" in read("scripts/lab_run_web.sh")


@needs_git
@pytest.mark.parametrize("path", [
    ".env", ".env.local", "instance/.settings_key", "logs/application.log", "models_cache/x", "certs/outbound-ca.crt",
    "nginx/ssl/server.crt", "backups/guardrails-20000101-000000.tar.gz", "certs/server.key",
])
def test_git_ignores_local_data_and_secrets(path):
    assert git("check-ignore", "-q", "--no-index", path).returncode == 0, "%s is not ignored" % path


def test_the_kit_is_described_by_its_own_document():
    readme = re.search(r'^readme = "([^"]+)"', read("pyproject.toml"), re.M).group(1)
    assert "aiguard" in read(readme).splitlines()[0].lower() + read(readme)[:400]
    assert readme != "README.md"  # that one is about the web app


def test_files_that_run_on_linux_have_lf_line_endings():
    names = [".env.example", "Dockerfile", "Makefile", "docker-compose.yml", "nginx/nginx.conf", "nginx/locations.conf"]
    names += ["scripts/" + path.name for path in (ROOT / "scripts").glob("*.sh")]
    assert [name for name in names if b"\r" in (ROOT / name).read_bytes()] == []
