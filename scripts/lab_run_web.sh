#!/usr/bin/env bash
# Start the AI Guardrails app (with Gateway Mode at /gateway) on a lab Linux host.
#
#   ./scripts/lab_run_web.sh            build the image if needed, then (re)start the container
#   ./scripts/lab_run_web.sh --rebuild  rebuild the image first (after a code or certs/ change)
#   ./scripts/lab_run_web.sh --stop     stop and remove the container
#
# One container, host networking: the app listens on this host's port APP_PORT
# (default 9000) and the gateway sees this host's own IP, so the demo rule's
# scope and the log matching use the right address without AIGUARD_LOCAL_IP.
# Settings come from .env (cp .env.example .env). Data stays on this host in
# ./instance (database, generated keys), ./logs (app log, aiguard run logs),
# ./models_cache (downloaded models) and ./backups (scripts/backup.py). The
# container runs as the user who starts this script, so those files belong to that
# user. Gateway Mode is always on here. To back up:
#   docker exec aiguard-web python scripts/backup.py
case "$(head -c 4096 -- "$0" 2>/dev/null || true)" in *$'\r'*) printf '%s\n' "This file has Windows (CRLF) line endings. Fix: sed -i 's/\r\$//' \"$0\"" >&2; exit 2 ;; esac # CRLF guard: this line ends in a comment so it still parses with CRLF
set -euo pipefail

cd "$(dirname "$0")/.."
IMAGE="${AIGUARD_IMAGE:-aiguard-web:lab}"
NAME="${AIGUARD_CONTAINER:-aiguard-web}"
command -v docker >/dev/null 2>&1 || { echo "Docker is not installed (Ubuntu: sudo apt-get install docker.io)." >&2; exit 1; }
SUDO=""
if [ "$(id -u)" -ne 0 ] && ! docker info >/dev/null 2>&1; then SUDO="sudo"; fi

# Stop first, then remove: on a stop, Gateway Mode discards unpublished changes and
# signs out of the management server. Removing a running container skips that.
remove_container() {
  $SUDO docker container inspect "$NAME" >/dev/null 2>&1 || return 1
  $SUDO docker stop -t 30 "$NAME" >/dev/null
  $SUDO docker rm "$NAME" >/dev/null
}

if [ "${1:-}" = "--stop" ]; then
  if remove_container; then echo "Stopped $NAME."; else echo "$NAME is not running."; fi
  exit 0
fi

if [ ! -f .env ]; then
  echo "Missing .env. Run: cp .env.example .env   then set DEFAULT_ADMIN_EMAIL and DEFAULT_ADMIN_PASSWORD." >&2
  exit 1
fi
if ! grep -qE '^DEFAULT_ADMIN_(PASSWORD|PASSWORD_HASH)=.+' .env; then
  echo "Set DEFAULT_ADMIN_PASSWORD in .env first (sign-in is refused without it)." >&2
  exit 1
fi

PORT="$( (grep -E '^APP_PORT=' .env || true) | tail -n 1 | cut -d= -f2 | tr -d "\r\"' ")"
case "$PORT" in ''|*[!0-9]*) PORT=9000 ;; esac
# With host networking Linux gives low ports to root only, and the container runs as this user.
LOWEST="$(cat /proc/sys/net/ipv4/ip_unprivileged_port_start 2>/dev/null || echo 1024)"
if [ "${AIGUARD_DOCKER_NET:-host}" = "host" ] && [ "$(id -u)" -ne 0 ] && [ "$PORT" -lt "$LOWEST" ]; then
  echo "Only root can use port $PORT on this host. Set APP_PORT in .env to $LOWEST or higher (installer: --port N)." >&2
  exit 1
fi

if [ "${1:-}" = "--rebuild" ] || ! $SUDO docker image inspect "$IMAGE" >/dev/null 2>&1; then
  if ! ls certs/*.crt >/dev/null 2>&1; then
    echo "Note: certs/ has no .crt file. Behind HTTPS Inspection the build's pip downloads fail;"
    echo "      copy the gateway's outbound CA to certs/outbound-ca.crt first (see certs/README.md)."
  fi
  echo "Building $IMAGE (first build takes 10-20 minutes)..."
  $SUDO docker build -t "$IMAGE" .
fi

# AIGUARD_DOCKER_NET=bridge publishes the port instead (then set AIGUARD_LOCAL_IP
# in .env to this host's IP, because the gateway sees the host, not the container).
if [ "${AIGUARD_DOCKER_NET:-host}" = "host" ]; then
  NET_ARGS=(--network host) OLLAMA_HOST=localhost
else
  NET_ARGS=(-p "${PORT}:${PORT}" --add-host host.docker.internal:host-gateway) OLLAMA_HOST=host.docker.internal
fi
# Unless .env names an Ollama server, use the one on this host.
OLLAMA_ARGS=()
if ! grep -qE '^OLLAMA_API_URL=.+' .env; then OLLAMA_ARGS=(-e "OLLAMA_API_URL=http://${OLLAMA_HOST}:11434"); fi

mkdir -p instance logs models_cache
(umask 077; mkdir -p backups)   # a backup holds the keys
if remove_container; then echo "Stopped the previous $NAME."; fi
# Earlier versions ran as root and left files here that only root can read.
ME="$(id -u):$(id -g)"
if [ -n "$(find instance logs models_cache backups ! -user "$(id -u)" -print -quit 2>/dev/null)" ]; then
  echo "Handing the files in instance/, logs/, models_cache/ and backups/ to $(id -un)..."
  $SUDO docker run --rm --network none --user 0:0 -v "$PWD:/kit" --entrypoint chown "$IMAGE" \
    -R "$ME" /kit/instance /kit/logs /kit/models_cache /kit/backups
fi
# Another program (for example an older copy of this app) on the same port would
# make the new container fail to start, and its /health would look like ours.
if command -v ss >/dev/null 2>&1; then
  BUSY="$($SUDO ss -ltnpH 2>/dev/null | awk -v p="$PORT" '{n=split($4,a,":"); if (a[n]==p) print}' || true)"
  if [ -n "$BUSY" ]; then
    echo "Port $PORT is already in use on this host by another program:" >&2
    echo "$BUSY" | sed 's/^/  /' >&2
    echo "Stop that program, or pick another port: set APP_PORT in .env (installer: --port N)." >&2
    exit 1
  fi
fi
# No extra rights, as in docker-compose.yml. Root without them cannot use a port below
# LOWEST, so a container started by root gets that one right back when it needs it.
RIGHTS=(--cap-drop ALL --security-opt no-new-privileges)
if [ "$(id -u)" -eq 0 ] && [ "$PORT" -lt "$LOWEST" ]; then RIGHTS+=(--cap-add NET_BIND_SERVICE); fi
# What -e sets here wins over .env: the paths must stay inside the mounted folders.
$SUDO docker run -d --name "$NAME" --restart unless-stopped --init --stop-timeout 30 \
  --user "$ME" "${RIGHTS[@]}" "${NET_ARGS[@]}" --env-file .env \
  -e APP_PORT="$PORT" -e HOME=/tmp -e GATEWAY_MODE_ENABLED=true \
  -e INSTANCE_DIR=/app/instance -e LOGS_DIR=/app/logs -e HF_HOME=/app/models_cache \
  -e BACKUP_DIR=/app/backups -e AIGUARD_HOME=/app/logs/aiguard ${OLLAMA_ARGS[@]+"${OLLAMA_ARGS[@]}"} \
  -v "$PWD/instance:/app/instance" \
  -v "$PWD/logs:/app/logs" \
  -v "$PWD/models_cache:/app/models_cache" \
  -v "$PWD/backups:/app/backups" \
  "$IMAGE" >/dev/null

echo "Started $NAME. Waiting for the app..."
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
    IP="$( (hostname -I 2>/dev/null || true) | awk '{print $1}')"
    echo "Ready: http://${IP:-<this-host>}:${PORT}  (sign in, then open Gateway Mode)"
    echo "CLI in the same container (shares logs and rollback points with the web console):"
    echo "  ${SUDO:+$SUDO }docker exec -it $NAME python -m aiguard setup"
    exit 0
  fi
  sleep 3
done
echo "The app did not answer on port ${PORT} within 3 minutes. Last log lines:" >&2
$SUDO docker logs --tail 40 "$NAME" >&2
exit 1
