"""Work in the background that a page watches. Only one job of a list runs at a time.

A job has id, start(), is_running(), cancel() and snapshot(). Progress is kept in memory;
every finished input is saved as a run, so a finished job can be read after a restart.
"""

import threading
from collections import OrderedDict
from datetime import datetime

JOBS_KEPT = 10
STOPPED_BY_ERROR = "Stopped by an error. The application log has the details."


class JobIsRunning(Exception):
    """Another job of this list has not finished yet."""


class JobList:
    """The jobs of one kind in one app."""

    def __init__(self, app):
        self.app = app
        self._lock = threading.Lock()
        self._jobs = OrderedDict()

    def run(self, job):
        """Start a job. Raises JobIsRunning."""
        with self._lock:
            if any(other.is_running() for other in self._jobs.values()):
                raise JobIsRunning
            self._jobs[job.id] = job
            while len(self._jobs) > JOBS_KEPT:
                self._jobs.popitem(last=False)
        job.start()
        return job

    def find(self, job_id):
        """The job with this id, or None."""
        with self._lock:
            return self._jobs.get(job_id)

    def all(self):
        """The jobs that are kept, the newest first."""
        with self._lock:
            return list(reversed(self._jobs.values()))

    def newest(self):
        """The job that was started last, or None."""
        with self._lock:
            return next(reversed(self._jobs.values()), None)

    def forget_finished(self):
        """Forget the finished jobs, when their saved runs are deleted."""
        with self._lock:
            for job_id in [i for i, job in self._jobs.items() if not job.is_running()]:
                del self._jobs[job_id]


def iso_time(seconds):
    """A time.time() value as text with the time zone, or None."""
    if seconds is None:
        return None
    return datetime.fromtimestamp(seconds).astimezone().isoformat(timespec="seconds")
