"""Plays the part of "docker" for scripts/migrate_to_volumes.sh.

The container's /app is the folder $FAKE/app and a volume is a folder in $FAKE/volumes,
so the script's own Python code runs for real on real files.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

FAKE = Path(os.environ["FAKE"])
VOLUMES = FAKE / "volumes"
# Only root may give files away, and Windows has no owners: write down who would get what.
RECORD_OWNERS = """
import json, os
def chown(path, uid, gid, **options):
    with open(os.path.join(os.environ["FAKE"], "owners.txt"), "a", encoding="utf-8") as record:
        record.write(json.dumps([os.path.relpath(path, os.path.join(os.environ["FAKE"], "to")), uid, gid]) + "\\n")
os.chown = chown
"""


def option(args, name):
    return [args[i + 1] for i, arg in enumerate(args) if arg == name]


def python(args):
    """Run "python -I -c CODE ..." on this machine."""
    return subprocess.run([sys.executable, *args]).returncode


def run(args):
    mounts = [value.split(":") for value in option(args, "-v")]
    program = option(args, "--entrypoint")[0]
    if program == "ls":
        print("\n".join(sorted(os.listdir(VOLUMES / mounts[0][0]))))
        return 0
    if os.environ.get("FAKE_IMPORT_FAILS"):
        sys.stdin.buffer.read()
        return 3
    target = FAKE / "to"
    for volume, folder, *_ in mounts:
        (target / folder.rsplit("/", 1)[1]).mkdir(parents=True)
    rest = args[args.index("-I"):]
    program = rest.index("-c") + 1
    rest[program] = RECORD_OWNERS + rest[program]
    code = python([str(target) if a == "/to" else a for a in rest])
    for volume, folder, *_ in mounts:
        shutil.rmtree(VOLUMES / volume)
        shutil.move(str(target / folder.rsplit("/", 1)[1]), str(VOLUMES / volume))
    return code


def main(args):
    if args[0] == "info":
        return 0
    if args[0] == "ps":
        print(os.environ.get("FAKE_CONTAINERS", "app-web-1"))
        return 0
    if args[0] == "inspect":
        answers = {".State.Running": "true", ".Mounts": os.environ.get("FAKE_MOUNT", "bind"), ".Image": "sha256:0"}
        print(next(answer for key, answer in answers.items() if key in args[2]))
        return 0
    if args[:2] == ["volume", "inspect"]:
        return 0 if (VOLUMES / args[2]).is_dir() else 1
    if args[:2] == ["volume", "create"]:
        (VOLUMES / args[2]).mkdir(parents=True)
        return 0
    if args[:2] == ["volume", "rm"]:
        for name in args[2:]:
            shutil.rmtree(VOLUMES / name)
        return 0
    if args[0] == "exec":
        return python([str(FAKE / "app") if a == "/app" else a for a in args[3:]])
    if args[0] == "run":
        return run(args)
    raise SystemExit("unexpected: docker %s" % " ".join(args[:3]))


sys.exit(main(sys.argv[1:]))
