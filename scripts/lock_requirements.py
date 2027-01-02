#!/usr/bin/env python3
"""Write the lock files: exact versions with hashes for every package.

    python scripts/lock_requirements.py                     after a change in a .in file
    python scripts/lock_requirements.py --upgrade           move everything to the newest version
    python scripts/lock_requirements.py --upgrade NAME ...  move only these packages
    python scripts/lock_requirements.py --check             fail when a lock file is out of date

    requirements.txt        the image: Linux on x86_64, Python 3.12, CPU build of torch
    requirements-torch.txt  torch and what it needs, the same versions (a layer of its own)
    requirements-dev.txt    the app without machine learning, and the tools: any system, Python 3.10+
    requirements-kit.txt    the tests of the aiguard command line: any system, Python 3.8+

Needs uv (in requirements-dev.txt) and the internet. Versions that are already locked
stay as they are unless --upgrade says otherwise.
"""

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TORCH_INDEX = "https://download.pytorch.org/whl/cpu"
IMAGE = ["--python-version", "3.12", "--python-platform", "x86_64-manylinux_2_28", "--torch-backend", "cpu"]
# Lock file -> options for uv. The order matters: "locked.txt" holds the versions of the first file.
LOCKS = {
    "requirements.txt": IMAGE + ["--override", "requirements-overrides.txt"],
    "requirements-torch.txt": IMAGE + ["--constraint", "locked.txt"],
    "requirements-dev.txt": ["--universal", "--python-version", "3.10", "--constraint", "locked.txt"],
    "requirements-kit.txt": ["--universal", "--python-version", "3.8"],
}
FROM_TORCH_INDEX = ("requirements.txt", "requirements-torch.txt")


def pins(text):
    """The locked packages of a file: {(name, environment marker): version}."""
    found = {}
    for line in text.splitlines():
        match = re.match(r"([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==([^\s;\\]+)\s*(?:;\s*(.*?))?\s*\\?$", line)
        if match:
            found[match.group(1).lower(), match.group(3) or ""] = match.group(2)
    return found


def header(name):
    lines = ["# Written by scripts/lock_requirements.py from %s. Do not edit; run: make lock" % name.replace(".txt", ".in")]
    if name in FROM_TORCH_INDEX:
        lines += ["# Install with: pip install --no-deps --require-hashes -r %s" % name,
                  "--extra-index-url " + TORCH_INDEX]
    return "\n".join(lines) + "\n\n"


def without_index(text):
    """The lock file as uv should read it. With the line for torch's index, uv would take
    every package it finds there from that index, and it has old versions of many."""
    return "".join(line for line in text.splitlines(True) if not line.startswith("--extra-index-url"))


def compile_lock(folder, name, upgrade):
    """Resolve one file in ``folder``. uv keeps the versions it finds in the existing lock file."""
    command = [sys.executable, "-m", "uv", "pip", "compile", name.replace(".txt", ".in"), "--output-file", name,
               "--generate-hashes", "--no-header", "--quiet", *LOCKS[name]]
    if upgrade == []:
        command.append("--upgrade")
    for package in upgrade or ():
        command += ["--upgrade-package", package]
    subprocess.run(command, cwd=str(folder), check=True)
    path = folder / name
    resolved = path.read_text(encoding="utf-8")
    if name == "requirements.txt":
        (folder / "locked.txt").write_text(resolved, encoding="utf-8")
    path.write_bytes((header(name) + resolved).encode("utf-8"))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Write the lock files requirements*.txt.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="change nothing; fail when a lock file is out of date")
    mode.add_argument("--upgrade", nargs="*", metavar="NAME", help="take newer versions, of these packages or of all")
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary)
        for path in ROOT.glob("requirements*"):
            (folder / path.name).write_text(without_index(path.read_text(encoding="utf-8")), encoding="utf-8")
        try:
            for name in LOCKS:
                compile_lock(folder, name, args.upgrade)
        except subprocess.CalledProcessError:
            print("The packages could not be resolved. The reason is above; no file was changed.", file=sys.stderr)
            return 1

        if not args.check:
            for name in LOCKS:
                shutil.copy(str(folder / name), str(ROOT / name))
            print("Wrote %s." % ", ".join(LOCKS))
            return 0

        # Hashes are left out: a project may add files for more systems to a release later.
        stale = [name for name in LOCKS if pins((folder / name).read_text(encoding="utf-8"))
                 != pins((ROOT / name).read_text(encoding="utf-8"))]
        for name in stale:
            print("%s does not match its .in file. Run: make lock" % name, file=sys.stderr)
        return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
