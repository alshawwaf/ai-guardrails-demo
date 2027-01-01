"""Turns for the models that run on local hardware: LLM Guard here, and Ollama.

They are slow, and every waiting request holds one of the few threads of the server. So
only some run at once, a request waits a short while for its turn, and then says that the
model is busy instead of blocking the whole app.
"""

import threading
from contextlib import contextmanager

WAIT_SECONDS = 30


class ModelIsBusy(Exception):
    """No turn came free in time."""


class Turns:
    """At most ``at_once`` pieces of work at the same time."""

    def __init__(self, at_once):
        self._free = threading.BoundedSemaphore(at_once)

    @contextmanager
    def take(self):
        """Hold a turn inside the with block. Raises ModelIsBusy."""
        if not self._free.acquire(timeout=WAIT_SECONDS):
            raise ModelIsBusy
        try:
            yield
        finally:
            self._free.release()


LLM_GUARD = Turns(1)
# Ollama queues by itself. Two: a background job and the presenter's own run.
OLLAMA = Turns(2)
