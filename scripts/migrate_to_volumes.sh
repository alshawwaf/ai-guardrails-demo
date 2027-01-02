#!/usr/bin/env bash
# Move the data of an older installation into Docker volumes. Run it once, on the
# Docker host, BEFORE you deploy the version with the new docker-compose.yml.
#
#   bash migrate_to_volumes.sh              copy the data, check it, say what to do next
#   bash migrate_to_volumes.sh --dry-run    only check that it can be done
#
# Why before: the older version kept the database, the key files and the logs in
# the code folder, and Dokploy deletes that folder on every deploy. Once the new
# version is deployed, there is nothing left to copy.
#
# The running container is only read. Everything is copied out of it, not out of
# the folder on the host: a deploy may already have replaced that folder. One
# exception: if the old database has writes waiting in a "-wal" file and no
# program has it open, SQLite moves them into the database file when the copy
# is done. No row is lost, and the old app never switched that file on. The
# script needs Docker and nothing else, and it can be used as a single file.
#
# Options:
#   --container NAME   the web container, when more than one is found
#   --prefix NAME      start of the volume names (default ai-guardrails-demo); set
#                      VOLUME_PREFIX in .env to the same value
#   --skip-models      leave out the downloaded models; the app downloads them again
#   --dry-run          check only, change nothing
#   -h, --help         this help
set -euo pipefail

PREFIX="${VOLUME_PREFIX:-ai-guardrails-demo}"
CONTAINER="" DRY_RUN=0 MODELS=models
APP_UID=10001   # the user "app" in the new image (Dockerfile)
VOLUMES=(instance logs backups models)

usage() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }
stop() { printf 'STOPPED: %s\n' "$1" >&2; shift; if [ $# -gt 0 ]; then printf '  %s\n' "$@" >&2; fi; exit 1; }
need_value() { if [ $# -lt 2 ] || [ -z "$2" ]; then echo "$1 needs a value (see --help)" >&2; exit 2; fi; }

while [ $# -gt 0 ]; do
  case "$1" in
    --container) need_value "$@"; CONTAINER="$2"; shift 2 ;;
    --prefix) need_value "$@"; PREFIX="$2"; shift 2 ;;
    --skip-models) MODELS=no-models; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
done

command -v docker >/dev/null 2>&1 || stop "Docker is not installed on this machine." "Run this on the Docker host."
docker info >/dev/null 2>&1 || stop "This user cannot use Docker." "Run it again with sudo, or as root."

# --- Part 1, runs in the old container: writes one tar stream to standard output.
# The database comes from SQLite's own backup, so it is complete and consistent
# although the app keeps running. Temporary files are removed again.
# Arguments: app folder, "models" or "no-models", "check" or "export".
# shellcheck disable=SC2016  # Python code, not for the shell to expand
EXPORT_PY='
import hashlib, io, json, os, sqlite3, sys, tarfile, tempfile
app, models, mode = sys.argv[1:4]
def fail(text):
    sys.stderr.write(text + "\n"); sys.exit(3)
saved = {}
try:
    from dotenv import dotenv_values
    saved = dotenv_values(os.path.join(app, ".env"))
except ImportError:
    pass
def setting(name):
    return (os.environ.get(name) or saved.get(name) or "").strip()
instance, logs = os.path.join(app, "instance"), os.path.join(app, "logs")
db = os.path.join(instance, "demo_logs.db")
same = lambda path, usual: os.path.normpath(path) == os.path.normpath(usual)
# The old version counted a relative DB_PATH from the instance folder, the other two from its own.
for name, usual, start in (("DB_PATH", db, instance), ("INSTANCE_DIR", instance, app), ("LOGS_DIR", logs, app)):
    if setting(name) and not same(os.path.join(start, setting(name)), usual):
        fail("%s is set to %s, so the data is not in the usual folder. Copy it by hand." % (name, setting(name)))
if setting("DATABASE_URL"):
    fail("DATABASE_URL is set, so the database is not in the usual folder. Copy it by hand.")
if not os.path.isfile(db):
    fail("There is no database at %s in the container. If a deploy already replaced the folder, the data is gone." % db)
with tempfile.TemporaryDirectory() as scratch:
    copy = os.path.join(scratch, "demo_logs.db")
    source = sqlite3.connect(db, timeout=30)
    target = sqlite3.connect(copy)
    source.backup(target)
    source.close()
    target.execute("PRAGMA journal_mode=DELETE")
    if target.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        fail("The database in the container is damaged. Nothing was copied.")
    tables = [row[0] for row in target.execute("SELECT name FROM sqlite_master WHERE type=? ORDER BY name", ("table",))]
    rows = dict((t, target.execute("SELECT COUNT(*) FROM \"%s\"" % t.replace("\"", "\"\"")).fetchone()[0]) for t in tables)
    target.close()
    keys = {}
    for name in (".settings_key", ".flask_secret", ".settings_format"):
        path = os.path.join(app, "instance", name)
        if os.path.isfile(path):
            with open(path, "rb") as handle:
                keys[name] = hashlib.sha256(handle.read()).hexdigest()
    triggers = os.path.join(app, "data", "triggers.json")
    changed = False
    if os.path.isfile(triggers):
        with open(triggers, "rb") as handle:
            found = hashlib.sha256(handle.read().replace(b"\r\n", b"\n")).hexdigest()
        changed = found != "79a22ebe3354f610d1e93cb1f4d7fc764972cbf8ca9b6cf7e2d7a6a37210894f"
    if mode == "check":
        print("  database: %s" % ", ".join("%d %s" % (rows[t], t) for t in tables))
        print("  key files: %s" % (", ".join(sorted(keys)) or "none (versions without Gateway Mode had none)"))
        if changed:
            print("  note: data/triggers.json was changed on this host. The new version brings its own library;")
            print("        your copy is kept as triggers-before-volumes.json in the backups volume.")
            print("        If git pull stops because of this file, run after the copy: git checkout -- data/triggers.json")
        if setting("DB_PATH") and not os.path.isabs(setting("DB_PATH")):
            print("  note: DB_PATH is set to %s. The new version looks for it in another folder." % setting("DB_PATH"))
            print("        Remove that line before you deploy, or the app starts with an empty database.")
        # Only .env counts: the old Compose file set this itself, whatever .env said.
        if (saved.get("RATE_LIMIT_STORAGE") or "").strip().startswith("redis"):
            print("  note: .env sets RATE_LIMIT_STORAGE to Redis, which the new version does not start by itself.")
            print("        Remove that line before you deploy, or the log fills with warnings. To keep Redis, see .env.example.")
        sys.exit(0)
    out = tarfile.open(fileobj=sys.stdout.buffer, mode="w|")
    def add(path, name):
        try:
            member = out.gettarinfo(path, name)
            if member is None:
                return
            if not member.isreg():
                out.addfile(member)
                return
            with open(path, "rb") as handle:
                out.addfile(member, handle)
        except FileNotFoundError:
            pass
    report = json.dumps({"rows": rows, "keys": keys}).encode()
    member = tarfile.TarInfo("report.json")
    member.size = len(report)
    out.addfile(member, io.BytesIO(report))
    add(copy, "instance/demo_logs.db")
    folders = [("instance", "instance"), ("logs", "logs"), ("backups", "backups")]
    if models == "models":
        folders.append(("models_cache", "models"))
    for folder, volume in folders:
        top = os.path.join(app, folder)
        for here, subfolders, files in os.walk(top):
            inside = os.path.relpath(here, top)
            for name in sorted(subfolders + files):
                relative = os.path.normpath(os.path.join(inside, name)).replace(os.sep, "/")
                if volume == "instance" and relative in ("demo_logs.db", "demo_logs.db-wal", "demo_logs.db-shm", "demo_logs.db-journal"):
                    continue
                add(os.path.join(here, name), volume + "/" + relative)
    if changed:
        add(triggers, "backups/triggers-before-volumes.json")
    out.close()
'

# --- Part 2, runs in a new container with the empty volumes: unpacks the stream,
# hands the files to the app user, then checks the copy against the report.
# Arguments: target folder, user id.
# shellcheck disable=SC2016
IMPORT_PY='
import hashlib, json, os, sqlite3, sys, tarfile
to, uid = sys.argv[1], int(sys.argv[2])
def fail(text):
    sys.stderr.write(text + "\n"); sys.exit(3)
report = None
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as stream:
    if hasattr(tarfile, "tar_filter"):
        stream.extraction_filter = tarfile.tar_filter
    for member in stream:
        if member.name == "report.json":
            report = json.loads(stream.extractfile(member).read().decode())
        else:
            stream.extract(member, to)
if report is None:
    fail("Nothing arrived from the old container.")
instance = os.path.join(to, "instance")
db = sqlite3.connect(os.path.join(instance, "demo_logs.db"))
if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
    fail("The copied database is damaged.")
for table, count in report["rows"].items():
    copied = db.execute("SELECT COUNT(*) FROM \"%s\"" % table.replace("\"", "\"\"")).fetchone()[0]
    if copied != count:
        fail("The table %s has %d rows in the copy and %d in the original." % (table, copied, count))
db.close()
for name, checksum in report["keys"].items():
    with open(os.path.join(instance, name), "rb") as handle:
        if hashlib.sha256(handle.read()).hexdigest() != checksum:
            fail("The key file %s differs in the copy." % name)
if hasattr(os, "chown"):
    for here, folders, files in os.walk(to):
        for name in folders + files:
            os.chown(os.path.join(here, name), uid, uid, follow_symlinks=False)
for folder in ("instance", "logs", "backups", "models"):
    os.chmod(os.path.join(to, folder), 0o700)
os.chmod(os.path.join(instance, "demo_logs.db"), 0o600)
for name in report["keys"]:
    os.chmod(os.path.join(instance, name), 0o600)
sys.stderr.write("  checked: the database is sound, all row counts and key files match\n")
'

# --- Find the old container
if [ -z "$CONTAINER" ]; then
  FOUND="$(docker ps --filter label=com.aiguardrails.service=web --format '{{.Names}}')"
  case "$(printf '%s' "$FOUND" | grep -c . || true)" in
    0) stop "No running web container was found." \
            "The data is copied out of the running container, so it must be up. Start it, or name it with --container." ;;
    1) CONTAINER="$FOUND" ;;
    *)
      # shellcheck disable=SC2086  # one argument per name
      stop "More than one web container is running. Name the right one with --container:" $FOUND ;;
  esac
fi
[ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || true)" = true ] \
  || stop "The container $CONTAINER is not running." "Start it with: docker start $CONTAINER"
if [ "$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/app/instance"}}{{.Type}}{{end}}{{end}}' "$CONTAINER")" = volume ]; then
  stop "$CONTAINER already keeps its data in a volume. There is nothing to move."
fi
IMAGE="$(docker inspect -f '{{.Image}}' "$CONTAINER")"
echo "Old container: $CONTAINER"

# --- The targets must be empty
EXISTING=()
for name in "${VOLUMES[@]}"; do
  volume="$PREFIX-$name"
  docker volume inspect "$volume" >/dev/null 2>&1 || continue
  content="$(docker run --rm --network none --user 0:0 -v "$volume:/v:ro" --entrypoint ls "$IMAGE" -A /v)" \
    || stop "Could not look into the volume $volume."
  [ -z "$content" ] || stop "The volume $volume already holds data, so nothing was copied." \
    "If it comes from an earlier try that you do not need: docker volume rm $volume" \
    "For a second installation on this host, use --prefix NAME."
  EXISTING+=("$volume")
done

echo "Data in the old container:"
docker exec "$CONTAINER" python -I -c "$EXPORT_PY" /app "$MODELS" check \
  || stop "The data cannot be copied (see above). Nothing was changed."
if [ "$DRY_RUN" = 1 ]; then
  echo "Dry run: everything is ready, nothing was changed."
  exit 0
fi

# --- Copy. Volumes made here are removed again when something goes wrong.
CREATED=()
undo() {
  local code=$?
  if [ "$code" != 0 ] && [ "${#CREATED[@]}" -gt 0 ]; then
    docker volume rm "${CREATED[@]}" >/dev/null 2>&1 || true
    echo "The new volumes were removed again. The old container was not changed." >&2
  fi
  exit "$code"
}
trap undo EXIT
trap 'exit 130' INT TERM
for volume in ${EXISTING[@]+"${EXISTING[@]}"}; do
  docker volume rm "$volume" >/dev/null || stop "The empty volume $volume is in use by another container."
done
for name in "${VOLUMES[@]}"; do
  docker volume create "$PREFIX-$name" >/dev/null
  CREATED+=("$PREFIX-$name")
done

echo "Copying (the models can take a few minutes)..."
docker exec "$CONTAINER" python -I -c "$EXPORT_PY" /app "$MODELS" export \
  | docker run --rm -i --network none --user 0:0 \
      -v "$PREFIX-instance:/to/instance" -v "$PREFIX-logs:/to/logs" \
      -v "$PREFIX-backups:/to/backups" -v "$PREFIX-models:/to/models" \
      --entrypoint python "$IMAGE" -I -c "$IMPORT_PY" /to "$APP_UID" \
  || stop "The copy failed."

cat <<TEXT

Done. The data is in the volumes $PREFIX-instance, -logs, -backups and -models.
The old container still runs and was not changed.

Next:
  1. Check that the new image is published (GitHub, Actions, the latest run is green).
  2. Deploy the new version now. What is logged until then is not copied.
  3. Sign in, look at the number of entries on the Logs page, and run one scan to
     see that the saved keys still work.
  4. The old Redis containers are not used any more. List them with
       docker ps --filter label=com.aiguardrails.service=redis --filter label=com.aiguardrails.demo=true
       docker ps --filter label=com.aiguardrails.service=redis-ui
     and remove them with: docker rm -f NAME
The previous version does not read the volumes, and it needs its own image. Before you
go back to it, read docs/MOVE_DATA.md. The data stays in the volumes for the
next deploy of the new version.
TEXT
