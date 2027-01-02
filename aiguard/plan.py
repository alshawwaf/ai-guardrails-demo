"""Change plans: build (read-only), apply (with approval), roll back.

A plan is built from a data-driven template (:mod:`aiguard.templates`):

* :func:`build_plan` resolves the gateway, policy package, threat / HTTPS layer and the
  protected scope, detects the AI Agent Security field names the server uses, probes
  every object it would create (``show-*`` only -- building a plan never changes
  anything) and renders the template into :class:`PlanStep` objects. An object that
  already exists and was created by the kit (``comments`` contain "AI Guard Demo Kit")
  is updated; one that belongs to someone else stops the plan (name conflict). A step
  whose command the server does not have becomes a "You do this" manual step.
* :func:`apply_plan` runs an approved plan: changes -> rollback point -> publish ->
  install -> gateway scripts (content moderation). Any failure before publish discards
  the session ("Nothing was changed."), unless the server had already accepted the
  publish (lost connection, timeout, an error while polling its task): then the outcome
  is unknown and the rollback point stays usable (status ``publish-unknown``). The
  rollback point (object UIDs + undo commands, no secrets) is written to
  :class:`~aiguard.state.State` *before* publish, and a gateway script's undo is recorded
  *before* the script runs. A failed or uncertain install reports, per policy type, what
  the gateway still enforces (``ApplyResult.install_status``). A gateway script the user
  has to finish by hand is a warning (``ApplyResult.notices``), not a failed apply.
* :func:`rollback` undoes a rollback point in reverse order, publishes and installs.
  Objects that are already gone are skipped with a note, so running it twice is safe.
  Created objects are deleted. Changed settings (HTTPS Inspection, content moderation) go
  back to the values they had before the plan, as far as those could be read;
  :func:`undo_preview` says what a rollback point will do.

Template rendering: ``{var}`` inside a string is replaced by the variable's text; a
string that is exactly ``"{var}"`` is replaced by the value itself (list, bool, dict).
Dict keys may be templated too (``"{ai.enable}"``). ``{secret:name}`` takes the value
from the ``secrets`` dict: the real value goes into ``PlanStep.payload`` (memory only),
``display_payload`` shows ``mask_secret(value)`` and the value is registered with
:func:`aiguard.redact.register_secret`. Unknown variables raise :class:`PlanError`.

Everything displayable (:meth:`Plan.to_dict`, :meth:`Plan.api_calls`, log lines, state)
is built from display payloads and passed through :func:`aiguard.redact.redact_obj`.

This module only holds the public names. The code is in :mod:`aiguard.planning`.
"""

from __future__ import annotations

from .planning.apply import apply_plan
from .planning.build import build_plan
from .planning.model import (THREAT_TRACKS, ApplyResult, Plan, PlanOptions, PlanStep,
                             client_host_name, compute_plan_id)
from .planning.render import render_value
from .planning.undo import in_use_text, rollback, undo_preview
from .templates import MARKER

__all__ = [
    "PlanOptions",
    "PlanStep",
    "Plan",
    "ApplyResult",
    "build_plan",
    "apply_plan",
    "rollback",
    "undo_preview",
    "in_use_text",
    "compute_plan_id",
    "client_host_name",
    "render_value",
    "THREAT_TRACKS",
    "MARKER",
]
