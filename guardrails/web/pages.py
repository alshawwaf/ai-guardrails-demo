"""The pages that only show something: playground, dashboard, logs, benchmark, API docs."""

from flask import Blueprint, render_template
from flask_login import login_required

from guardrails.providers import anthropic, azure_openai, gemini, ollama, openai
from guardrails.scanners import azure_content_safety
from guardrails.settings.store import setting_or_env

bp = Blueprint("pages", __name__)


def _render_playground():
    # The default provider and model apply until the browser has its own saved choice,
    # so a deployment can name a model that works out of the box.
    return render_template(
        "playground.html",
        available_models=openai.list_models(),
        azure_deployment=setting_or_env("AZURE_OPENAI_DEPLOYMENT", "gpt-4o-mini-2024-07-18"),
        gemini_models=gemini.list_models(),
        ollama_models=ollama.list_models(),
        anthropic_models=anthropic.list_models(),
        is_azure_openai_configured=azure_openai.has_key_and_endpoint(),
        is_azure_content_safety_configured=azure_content_safety.is_configured(),
        default_provider=setting_or_env("DEFAULT_LLM_PROVIDER", "ollama"),
        default_model=setting_or_env("DEFAULT_LLM_MODEL", ollama.DEFAULT_MODEL),
    )


@bp.route("/")
@login_required
def index():
    return _render_playground()


@bp.route("/playground")
@login_required
def playground():
    return _render_playground()


@bp.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@bp.route("/logs")
@login_required
def logs():
    return render_template("logs.html")


@bp.route("/benchmarking")
@login_required
def benchmarking():
    """
    Render the competitor benchmarking dashboard.
    """
    return render_template(
        "benchmarking.html",
        is_azure_content_safety_configured=azure_content_safety.is_configured(),
    )


@bp.route("/apidocs/")
def apidocs():
    return render_template("swagger.html")
