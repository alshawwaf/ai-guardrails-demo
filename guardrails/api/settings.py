"""What is configured, for the pages."""

from flask import Blueprint, jsonify
from flask_login import login_required

from guardrails.guard_client import guard_credentials
from guardrails.providers import azure_openai
from guardrails.scanners import azure_content_safety
from guardrails.settings.form import secret_setting_status, settings_status
from guardrails.settings.registry import SECRET_SETTINGS

bp = Blueprint("api_settings", __name__)


@bp.route("/api/settings", methods=["GET"])
@login_required
def get_api_settings():
    """
    Configuration status for the frontend (booleans and masked hints only).
    ---
    tags:
      - Settings
    responses:
      200:
        description: Which providers are configured; secret values are never returned
    """
    demo_api_key, demo_project_id = guard_credentials()

    return jsonify(
        {
            "guardrails_configured": bool(demo_api_key and demo_project_id),
            # Scans need only the key (no project ID: Lakera's default policy).
            "guardrails_key_configured": bool(demo_api_key),
            "azure_cs_configured": azure_content_safety.is_configured(),
            "azure_configured": azure_openai.is_configured(),
            "project_id_set": bool(demo_project_id),
            "masked": {
                setting.key: secret_setting_status(setting.key)["masked"]
                for setting in SECRET_SETTINGS
            },
            # source: saved, env, default, or "" when there is no value.
            "settings": settings_status(),
        }
    )
