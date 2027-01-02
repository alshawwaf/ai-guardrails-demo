"""How the app is started: the container's entry script, its server settings, and the lab script."""

from __future__ import annotations

import os
import re
import runpy
import shutil
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = sorted(path.name for path in (ROOT / "scripts").glob("*.sh"))


@pytest.mark.parametrize("name", SCRIPTS)
def test_shell_scripts_parse(shell, name):
    result = shell.run("bash", "-n", "scripts/" + name)
    assert result.returncode == 0, result.stderr


# ---------------------------------------------------------------------------
# The container
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("workers, warns", [("1", False), ("4", True)])
def test_the_entry_script_starts_gunicorn(shell, workers, warns):
    shell.program("gunicorn", 'echo "gunicorn $*" >> "$CALLS"\n')
    result = shell.run("sh", "scripts/entrypoint.sh", GUNICORN_WORKERS=workers)
    assert result.returncode == 0, result.stderr
    assert shell.recorded() == ["gunicorn --config scripts/gunicorn.conf.py app:app"]
    assert ("is ignored" in result.stderr) is warns


@pytest.fixture
def server_settings(monkeypatch):
    def load(**env):
        for name in ("APP_PORT", "GUNICORN_THREADS", "GUNICORN_TIMEOUT"):
            monkeypatch.delenv(name, raising=False)
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        return runpy.run_path(str(ROOT / "scripts" / "gunicorn.conf.py"))

    return load


def test_one_process_with_threads(server_settings):
    settings = server_settings()
    assert (settings["workers"], settings["worker_class"], settings["threads"]) == (1, "gthread", 8)
    assert settings["preload_app"] is False
    assert settings["bind"] == "0.0.0.0:9000"


def test_empty_or_unusable_numbers_fall_back_to_the_default(server_settings):
    settings = server_settings(APP_PORT="", GUNICORN_THREADS="0", GUNICORN_TIMEOUT="soon")
    assert (settings["bind"], settings["threads"], settings["timeout"]) == ("0.0.0.0:9000", 8, 120)
    assert server_settings(APP_PORT="9100")["bind"] == "0.0.0.0:9100"


def test_gateway_mode_has_time_to_sign_out(server_settings):
    """Open requests, then Gateway Mode's shutdown, fit in what Docker allows."""
    settings = server_settings()
    from gateway_mode.context import SHUTDOWN_WAIT_SECONDS

    assert settings["DRAIN_SECONDS"] + SHUTDOWN_WAIT_SECONDS < settings["graceful_timeout"] < 30


def test_stopping_closes_gateway_mode(server_settings, monkeypatch):
    settings = server_settings()
    closed = []
    gateway = types.SimpleNamespace(shutdown=lambda: closed.append(True))
    flask_app = types.SimpleNamespace(extensions={"gateway_mode": gateway})

    monkeypatch.setitem(sys.modules, "app", types.SimpleNamespace(app=flask_app))
    settings["worker_exit"](None, None)
    assert closed == [True]

    flask_app.extensions.clear()  # Gateway Mode is switched off
    settings["worker_exit"](None, None)
    monkeypatch.delitem(sys.modules, "app")  # gunicorn's main process never loads the app
    settings["worker_exit"](None, None)
    assert closed == [True]


def test_gunicorn_accepts_the_settings(server_settings):
    config = pytest.importorskip("gunicorn.config", reason="gunicorn runs on Linux only", exc_type=ImportError)
    settings = server_settings()
    cfg = config.Config()
    used = [name for name in settings if name in cfg.settings]
    assert {"bind", "workers", "threads", "timeout", "graceful_timeout", "post_worker_init", "worker_exit"} <= set(used)
    for name in used:
        cfg.set(name, settings[name])


# ---------------------------------------------------------------------------
# The lab host
# ---------------------------------------------------------------------------

LAB_DOCKER = r"""
echo "docker $*" >> "$CALLS"
case "$1 $2" in
  "container inspect") [ -n "${RUNNING:-}" ] ;;
esac
"""


@pytest.fixture
def kit(shell, tmp_path):
    """A copy of the lab script in a kit folder, with stand-ins for everything it calls."""
    folder = tmp_path / "kit"
    (folder / "scripts").mkdir(parents=True)
    shutil.copy(str(ROOT / "scripts" / "lab_run_web.sh"), str(folder / "scripts"))
    (folder / ".env").write_text("DEFAULT_ADMIN_PASSWORD=fake\nAPP_PORT=9100\n", newline="\n")
    shell.program("docker", LAB_DOCKER)
    shell.program("curl", "exit 0\n")
    shell.program("ss", "exit 0\n")
    return folder


def started_with(shell):
    return next(line for line in shell.recorded() if line.startswith("docker run -d"))


def test_the_lab_container_runs_as_the_user_with_gateway_mode(shell, kit):
    result = shell.run("bash", "scripts/lab_run_web.sh", cwd=kit, RUNNING="1")
    assert result.returncode == 0, result.stdout + result.stderr
    calls = shell.recorded()
    stop = next(n for n, line in enumerate(calls) if line.startswith("docker stop -t 30 aiguard-web"))
    remove = next(n for n, line in enumerate(calls) if line.startswith("docker rm aiguard-web"))
    assert stop < remove < calls.index(started_with(shell))

    command = started_with(shell)
    assert re.search(r"--user \d+:\d+ ", command)
    for part in ("--init", "--stop-timeout 30", "--cap-drop ALL", "--security-opt no-new-privileges", "GATEWAY_MODE_ENABLED=true", "APP_PORT=9100", "--network host",
                 "INSTANCE_DIR=/app/instance", "AIGUARD_HOME=/app/logs/aiguard", "/models_cache:/app/models_cache",
                 "BACKUP_DIR=/app/backups", "/backups:/app/backups"):
        assert part in command
    assert (kit / "backups").is_dir()
    # The image brings the app's data files; a mount would hide them.
    assert ":/app/data" not in command


@pytest.mark.parametrize("network, line, expected", [
    ("host", "", "OLLAMA_API_URL=http://localhost:11434"),
    ("bridge", "", "OLLAMA_API_URL=http://host.docker.internal:11434"),
    ("host", "OLLAMA_API_URL=http://10.0.0.5:11434\n", None),
])
def test_the_lab_container_finds_ollama(shell, kit, network, line, expected):
    with open(kit / ".env", "a", newline="\n") as env:
        env.write(line)
    assert shell.run("bash", "scripts/lab_run_web.sh", cwd=kit, AIGUARD_DOCKER_NET=network).returncode == 0
    command = started_with(shell)
    assert (expected in command) if expected else ("OLLAMA_API_URL" not in command)


@pytest.mark.parametrize("user, port, allowed", [("0", "80", True), ("0", "9100", False), ("1000", "9100", False)])
def test_only_root_with_a_low_port_keeps_the_right_to_use_it(shell, kit, user, port, allowed):
    shell.program("id", 'case "$1" in -un) echo somebody ;; *) echo "$AS_USER" ;; esac\n')
    shell.program("find", "exit 0\n")
    shell.program("cat", "echo 1024\n")  # the first port for everybody, as Linux has it
    (kit / ".env").write_text("DEFAULT_ADMIN_PASSWORD=fake\nAPP_PORT=%s\n" % port, newline="\n")
    result = shell.run("bash", "scripts/lab_run_web.sh", cwd=kit, AS_USER=user)
    assert result.returncode == 0, result.stdout + result.stderr
    command = started_with(shell)
    assert "--user %s:%s " % (user, user) in command and "--cap-drop ALL" in command
    assert ("--cap-add NET_BIND_SERVICE" in command) is allowed


@pytest.mark.skipif(hasattr(os, "getuid") and os.getuid() == 0, reason="root may use every port")
def test_a_port_for_root_only_is_refused_before_anything_stops(shell, kit):
    with open(kit / ".env", "a", newline="\n") as env:
        env.write("APP_PORT=0\n")  # below the limit of every host
    result = shell.run("bash", "scripts/lab_run_web.sh", cwd=kit, RUNNING="1")
    assert result.returncode == 1
    assert "Only root can use port 0" in result.stderr
    assert not [line for line in shell.recorded() if line.startswith(("docker stop", "docker rm", "docker run"))]


def test_the_lab_container_is_stopped_before_it_is_removed(shell, kit):
    result = shell.run("bash", "scripts/lab_run_web.sh", "--stop", cwd=kit, RUNNING="1")
    assert "Stopped aiguard-web" in result.stdout
    assert shell.run("bash", "scripts/lab_run_web.sh", "--stop", cwd=kit).stdout.startswith("aiguard-web is not running")


@pytest.mark.parametrize("name", ["lab_run_web.sh", "lab_install.sh"])
def test_no_lab_script_kills_the_container(name):
    code = [line for line in (ROOT / "scripts" / name).read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")]
    assert not [line for line in code if "docker rm -f" in line]


def test_an_update_of_the_lab_kit_keeps_all_data():
    """The update replaces the folder, so a folder that is not copied over is lost."""
    installer = (ROOT / "scripts" / "lab_install.sh").read_text(encoding="utf-8")
    mounted = set(re.findall(r'-v "\$PWD/(\w+):', (ROOT / "scripts" / "lab_run_web.sh").read_text(encoding="utf-8")))
    assert {"instance", "logs", "backups", "models_cache"} == mounted
    copied = set(re.search(r"for keep in ([^;]+);", installer).group(1).split())
    assert mounted - {"models_cache"} <= copied
    assert 'mv "$BAK/models_cache" "$DIR/models_cache"' in installer


def test_the_installer_finds_the_base_image(shell):
    """scripts/lab_install.sh pulls the image that the first FROM names."""
    installer = (ROOT / "scripts" / "lab_install.sh").read_text(encoding="utf-8")
    program = re.search(r"BASE_IMAGE=\"\$\(awk '([^']+)' Dockerfile", installer)
    result = shell.run("bash", "-c", 'awk "$1" Dockerfile', "bash", program.group(1))
    assert re.fullmatch(r"python:3\.12[\w.-]*(@sha256:[0-9a-f]{64})?", result.stdout.strip())


# ---------------------------------------------------------------------------
# The Makefile
# ---------------------------------------------------------------------------


@pytest.fixture
def make(shell):
    if shutil.which("make") is None:
        pytest.skip("make is not installed")
    shell.program("docker", 'echo "docker $*" >> "$CALLS"\n')
    return lambda *args: shell.run("bash", "-c", 'exec make --no-print-directory "$@"', "make", *args)


def test_make_lists_every_command(make):
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    targets = set(re.findall(r"^([a-z-]+):", makefile, re.M))
    listed = {line.split()[0] for line in make().stdout.splitlines() if line.strip()}
    assert listed == targets


def test_only_destroy_data_deletes_volumes():
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    recipes = dict(re.findall(r"^([a-z-]+):[^\n]*\n((?:\t[^\n]*\n)+)", makefile, re.M))
    deleting = [name for name, recipe in recipes.items() if re.search(r"down .*(-v|--volumes)|volume rm", recipe)]
    assert deleting == ["destroy-data"]


def test_destroy_data_needs_a_confirmation(shell, make):
    result = make("destroy-data")
    assert result.returncode != 0
    assert "CONFIRM=yes" in result.stderr
    assert shell.recorded() == []


HEALTH_CURL = """
echo "curl $*" >> "$CALLS"
case "$*" in
  *":$UP_ON/health"*) echo '{"status":"healthy","version":"dev"}' ;;
  *":80/health"*) echo "another web server" ;;
  *) exit 7 ;;
esac
"""


@pytest.mark.parametrize("up_on, port", [("9000", "9000"), ("80", "80"), ("9100", "9100")])
def test_health_finds_the_app_on_its_port_and_behind_nginx(shell, make, up_on, port):
    shell.program("curl", HEALTH_CURL)
    result = shell.run("make", "--no-print-directory", "health", "APP_PORT=" + ("9000" if port == "80" else port), UP_ON=up_on)
    assert result.returncode == 0, result.stderr
    assert "up on port %s:" % port in result.stdout


def test_health_is_not_fooled_by_another_web_server(shell, make):
    shell.program("curl", HEALTH_CURL)
    result = shell.run("make", "--no-print-directory", "health", "APP_PORT=9000", UP_ON="none")
    assert result.returncode != 0
    assert "does not answer on port 9000 or 80" in result.stderr
