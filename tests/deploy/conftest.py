"""Helpers for running the shell scripts with a stand-in for Docker."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def find_bash():
    """A bash that can run the scripts. On Windows that is the one of Git, not WSL's."""
    if os.name != "nt":
        return shutil.which("bash")
    git = shutil.which("git")
    for folder in Path(git).resolve().parents if git else ():
        if (folder / "bin" / "bash.exe").is_file():
            return str(folder / "bin" / "bash.exe")
    return None


# What the test suite sets for the app itself must not reach the scripts.
APP_SETTINGS = (
    "INSTANCE_DIR", "LOGS_DIR", "BACKUP_DIR", "DB_PATH", "DATABASE_URL", "AIGUARD_HOME", "HF_HOME", "APP_VERSION",
    "SETTINGS_ENCRYPTION_KEY", "FLASK_SECRET_KEY", "OLLAMA_API_URL", "APP_PORT", "VOLUME_PREFIX",
)


class Shell:
    """Runs scripts with a folder of stand-in programs first on PATH."""

    def __init__(self, bash, folder):
        self.bash = bash
        self.programs = folder / "programs"
        self.programs.mkdir()
        self.calls = folder / "calls.txt"
        self.env = dict(
            {name: value for name, value in os.environ.items() if name not in APP_SETTINGS},
            CALLS=self.calls.as_posix(),
            PYTHON=Path(sys.executable).as_posix(),
            PROGRAMS=self.programs.as_posix(),
            # Git Bash must hand "/app" to Windows programs as it is.
            MSYS_NO_PATHCONV="1",
            MSYS2_ARG_CONV_EXCL="*",
        )

    def program(self, name, body):
        path = self.programs / name
        path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8", newline="\n")
        path.chmod(0o755)

    def run(self, *args, cwd=ROOT, **env):
        # PATH is set inside bash, where the folder has its POSIX form on Windows too.
        start = (
            'if command -v cygpath >/dev/null; then PROGRAMS="$(cygpath -u "$PROGRAMS")"; fi; '
            'export PATH="$PROGRAMS:$PATH"; exec "$@"'
        )
        return subprocess.run(
            [self.bash, "-c", start, "bash", *args], cwd=str(cwd), env=dict(self.env, **env),
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
        )

    def recorded(self):
        return self.calls.read_text(encoding="utf-8").splitlines() if self.calls.exists() else []


@pytest.fixture
def shell(tmp_path):
    bash = find_bash()
    if bash is None:
        pytest.skip("bash is not installed")
    return Shell(bash, tmp_path)
