"""Gunicorn settings for the container (scripts/entrypoint.sh, docker-compose.dev.yml)."""

import os
import sys


def _whole_number(name, default):
    """The setting as a number of at least 1; the default when it is empty or unusable."""
    value = os.environ.get(name, "").strip()
    return int(value) if value.isdigit() and int(value) > 0 else default


bind = "0.0.0.0:%d" % _whole_number("APP_PORT", 9000)

# One process: Gateway Mode keeps its management sessions in memory. The app is
# loaded after the fork (no preload), because the threads torch starts do not survive one.
workers = 1
preload_app = False
worker_class = "gthread"
threads = _whole_number("GUNICORN_THREADS", 8)

# How long the worker may be silent before it is replaced. Loading the app counts,
# a slow answer from a model does not.
timeout = _whole_number("GUNICORN_TIMEOUT", 120)
# Longer than the 90 seconds Traefik keeps an idle connection, so the proxy never
# sends a request on a connection that the app is just closing.
keepalive = 95

# Stopping: open requests get DRAIN_SECONDS, then worker_exit() closes Gateway Mode,
# which can take about 8 seconds. Both must fit in graceful_timeout, and that must
# fit in the 30 seconds Docker waits (stop_grace_period, --stop-timeout).
DRAIN_SECONDS = 10
graceful_timeout = 25

# The heartbeat file in memory: a slow disk must not look like a dead worker.
worker_tmp_dir = "/dev/shm"
control_socket_disable = True

# Standard output and standard error, so "docker logs" shows both. The path is
# logged without its query string, which can hold search text.
accesslog = "-"
errorlog = "-"
access_log_format = '%(h)s "%(m)s %(U)s" %(s)s %(B)s %(M)sms'


def post_worker_init(worker):
    """Give open requests less time than the main process waits for the worker."""
    worker.cfg.set("graceful_timeout", DRAIN_SECONDS)


def worker_exit(server, worker):
    """Close Gateway Mode's management sessions before the process ends.

    The app also does this when Python exits, but Python first waits for every open
    request, and a slow one would use up the time Docker gives us.
    """
    app_module = sys.modules.get("app")  # not loaded in gunicorn's main process
    if app_module is None:
        return
    gateway = app_module.app.extensions.get("gateway_mode")
    if gateway is not None:
        gateway.shutdown()
