"""How the last request to each service went, for the readiness check.

Kept in memory, and only valid for the settings it was made with: after a change of the
key or the address nobody knows yet whether the service works.
"""

import hashlib
import time
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Contact:
    """How the last request to a service went."""

    ok: bool
    message: str
    code: object | None = None  # an HTTP status or a ProviderError code
    ms: int | None = None
    details: dict = field(default_factory=dict)
    at: float = field(default_factory=time.time)


_contacts = {}  # service -> (fingerprint of the settings, Contact)


def remember(service, settings, contact):
    """Keep the contact for exactly these settings. It replaces the one before."""
    _contacts[service] = (_fingerprint(settings), contact)


def last_contact(service, settings):
    """The Contact made with exactly these settings, or None."""
    fingerprint, contact = _contacts.get(service, (None, None))
    return contact if fingerprint == _fingerprint(settings) else None


def forget_all():
    """Every service counts as not tested again."""
    _contacts.clear()


def _fingerprint(settings):
    return hashlib.sha256(repr([str(value or "") for value in settings]).encode()).hexdigest()
