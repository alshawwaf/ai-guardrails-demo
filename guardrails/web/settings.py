"""The Settings page."""

from flask import Blueprint, redirect, render_template, request, url_for
from flask_login import login_required

from guardrails.limits import SETTINGS_SAVES, limiter
from guardrails.providers.registry import MODEL_PROVIDERS
from guardrails.readiness import MODEL_SERVICES
from guardrails.security.audit import audit
from guardrails.settings.form import (
    changes_for_audit,
    plain_setting_values,
    read_form,
    secret_setting_status,
    settings_warnings,
)
from guardrails.settings.registry import SECRET_SETTINGS
from guardrails.settings.store import save_settings

bp = Blueprint("settings", __name__)


def _provider_choices():
    """What can be the default: the pane that sets it up, and the model used without a name."""
    return [{"id": provider, "service": service, "model": MODEL_PROVIDERS[provider].default_model()}
            for service, provider in MODEL_SERVICES.items()]


def _render_settings(success=False, errors=None, values=None, status=200):
    secrets_status = {
        setting.field: secret_setting_status(setting.key) for setting in SECRET_SETTINGS
    }
    return (
        render_template(
            "settings.html",
            success=success,
            errors=errors or [],
            warnings=settings_warnings(),
            secrets=secrets_status,
            provider_choices=_provider_choices(),
            values=values if values is not None else plain_setting_values(),
        ),
        status,
    )


@bp.route("/settings", methods=["GET", "POST"])
@limiter.limit(SETTINGS_SAVES, methods=["POST"])
@login_required
def form():
    """Settings page. Secret values are write-only: they are never rendered back."""
    if request.method == "GET":
        return _render_settings(success=request.args.get("saved") == "1")

    submitted = read_form(request.form)
    if submitted.errors:
        return _render_settings(errors=submitted.errors, values=submitted.values, status=400)
    save_settings(submitted.changes)
    if submitted.changes:
        audit("Settings changed", changes_for_audit(submitted.changes))
    return redirect(url_for("settings.form", saved=1))
