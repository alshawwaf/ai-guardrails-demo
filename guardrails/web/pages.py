"""The pages that only show something: playground, dashboard, logs, benchmark, API docs."""

from flask import Blueprint, render_template
from flask_login import login_required

from guardrails.providers import azure_openai
from guardrails.providers.registry import default_model, default_provider
from guardrails.scanners import azure_content_safety

bp = Blueprint("pages", __name__)


def _render_playground():
    # No model lists here: the page reads them from /api/providers/models, so a provider
    # that does not answer cannot hold up the page. The default provider and model apply
    # until the browser has its own saved choice.
    provider = default_provider()
    return render_template(
        "playground.html",
        azure_deployment=azure_openai.default_model(),
        default_provider=provider,
        default_model=default_model(provider),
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
    """The API reference. Swagger UI comes from static/vendor."""
    return render_template("swagger.html")
