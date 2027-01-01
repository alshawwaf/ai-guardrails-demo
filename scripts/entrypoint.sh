#!/bin/sh
# Start the app in the container. scripts/gunicorn.conf.py holds the server settings.
set -eu

case "${GUNICORN_WORKERS:-1}" in
  1) ;;
  *) echo "GUNICORN_WORKERS=${GUNICORN_WORKERS} is ignored: Gateway Mode keeps sign-ins in the memory of one process. Use GUNICORN_THREADS to serve more requests at once." >&2 ;;
esac

exec gunicorn --config scripts/gunicorn.conf.py app:app
