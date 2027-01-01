"""Gateway Mode web console: pages and JSON API.

Pages (all extend base.html): ``/gateway/`` (redirects to the current step),
``/gateway/connect``, ``/preflight``, ``/configure``, ``/install``, ``/demo``,
``/diagnostics``.

JSON API under ``/gateway/api/`` (login required; POST bodies must be JSON objects,
anything else gets 415; same-origin is enforced app-wide by the app):

* ``POST connect`` {server, port, server_type, domain, auth, api_key | user+password,
  ca_pem?, clear_ca?, server_name?} -> {connect, warnings, discover_error, status}
* ``GET  status`` -> Session.status() + {"job", "web", "defaults"}
* ``POST gateway`` {name} ; ``POST preflight`` {package?} -> job
* ``POST lakera`` {api_key | use_saved, project_id, direct_check?} -> {lakera}
* ``POST plan`` {options} | {template: "https-inspection", add_rule} -> {plan, consent}
* ``POST apply`` {plan_id, typed: "APPROVE", acknowledge: true, confirm?, approver?}
  -> job
* ``POST rollback`` {rollback_id, install?, acknowledge?, approver?} -> job
* ``POST prompt`` {text, provider, expect, prompt_id?} -> {result, diagnosis, summary}
* ``POST scene`` {scene_id, provider} -> job
* ``GET  jobs/<id>`` -> job dict ; ``GET log?level=&component=&n=`` -> RunLog.tail
* ``GET  scenes`` ; ``GET report`` ; ``POST disconnect``
* additions: ``POST domain`` {domain} (MDS, same login), ``POST correlate`` (look for the
  gateway logs again), ``POST outbound-ca`` {ca_pem | clear | from_management} (trust the
  gateway's outbound CA for the prompts this server sends; ``from_management`` reads the
  public certificate with show-outbound-inspection-certificate), ``POST tls-check``
  {provider} (TLS handshake towards a provider, no prompt), ``POST discard`` (drop this
  session's unpublished changes), ``POST results/clear`` (start a new demo: forget the
  prompts sent so far).

``plan.consent`` (also in ``status.plan``, ``status.https_plan`` and each rollback point) is
what the user agrees to, built from the plan by :mod:`gateway_mode.consent`. A job has
``target`` (the plan or rollback point), ``may_change`` and ``state``: what is known about
the change, for a page that lost its connection.

The Guard API key saved in Settings is only used (``use_saved``) while connected to
``AIGUARD_MGMT_SERVER``; ``status.web.saved_key`` says why not. With ``AIGUARD_MGMT_LOCK``
the console connects to no other server.

Every JSON response passes through ``aiguard.redact.redact_obj``; secrets are never
returned or rendered (only masked hints such as ``****abcd``). It then passes through
:func:`gateway_mode.webtext.webify`: the engine's CLI wording in fix steps, states and
diagnoses becomes the console's own (fields and buttons), and errors get ``actions``
(rollback, HTTPS Inspection fix, outbound CA) the pages render as buttons. The run log
(``GET log``) and the report are returned verbatim.

The requests that reach another server are rate limited per signed-in user and client
address (:data:`gateway_mode.limits.RATE_LIMITS`) through the app's Flask-Limiter storage when it
is registered in ``current_app.extensions["limiter"]`` (an in-process window otherwise).

Defaults from the environment (:mod:`aiguard.envdefaults`, written to ``.env`` by the lab
installer): the Connect page is pre-filled with them and ``status`` carries a display-safe
``defaults`` object (no secrets, the CA file by name only). ``connect`` uses
``AIGUARD_MGMT_CA_FILE`` when the request has no ``ca_pem`` / ``clear_ca`` and this browser
uploaded no management CA (read in place: never copied into the per-session CA folder and
never deleted), and ``AIGUARD_MGMT_SERVER_NAME`` when the request has no ``server_name``
and the server is ``AIGUARD_MGMT_SERVER``.
"""

from __future__ import annotations

from .context import EXT_KEY, GatewayContext
from .views import bp, demo, logs, pages, policy, session  # noqa: F401 - registers the routes

__all__ = ["bp", "GatewayContext", "EXT_KEY"]
