"""The Settings page."""

from flask import Blueprint, redirect, render_template, request, url_for
from flask_login import login_required

from guardrails.providers import gemini, ollama
from guardrails.providers.base import forget_models
from guardrails.settings.form import (
    plain_setting_values,
    read_plain_fields,
    read_secret_fields,
    secret_setting_status,
    settings_warnings,
)
from guardrails.settings.registry import SECRET_SETTING_FIELDS
from guardrails.settings.store import delete_setting, set_setting

bp = Blueprint("settings", __name__)


def _render_settings(success=False, errors=None, values=None, status=200):
    secrets_status = {
        field: secret_setting_status(key) for field, key in SECRET_SETTING_FIELDS
    }
    return (
        render_template(
            "settings.html",
            success=success,
            errors=errors or [],
            warnings=settings_warnings(),
            secrets=secrets_status,
            values=values if values is not None else plain_setting_values(),
            gemini_models=gemini.list_models(),
            ollama_models=ollama.list_models(),
        ),
        status,
    )


@bp.route("/settings", methods=["GET", "POST"])
@login_required
def form():
    """Settings page. Secret values are write-only: they are never rendered back."""
    if request.method == "GET":
        return _render_settings(success=request.args.get("saved") == "1")

    cleared_keys, secret_updates, secret_errors = read_secret_fields(request.form)
    plain_updates, shown_values, plain_errors = read_plain_fields(request.form)
    errors = secret_errors + plain_errors
    if errors:
        return _render_settings(errors=errors, values=shown_values, status=400)

    for key in cleared_keys:
        delete_setting(key)
    for key, value in {**secret_updates, **plain_updates}.items():
        set_setting(key, value)
    forget_models("gemini", "ollama")  # new keys and addresses may offer other models
    return redirect(url_for("settings.form", saved=1))
