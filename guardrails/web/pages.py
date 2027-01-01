"""The pages that only show something: playground, dashboard, logs, one run, benchmark, API docs."""

from flask import Blueprint, render_template
from flask_login import login_required

from guardrails.runs.pairs import other_side
from guardrails.runs.store import find_run
from guardrails.scanners import azure_content_safety

bp = Blueprint("pages", __name__)


@bp.route("/")
@login_required
def index():
    """The start page is the playground."""
    return render_template("playground.html")


@bp.route("/playground")
@login_required
def playground():
    """The playground under its own address. Its script loads scenarios, models and runs."""
    return render_template("playground.html")


@bp.route("/dashboard")
@login_required
def dashboard():
    """The dashboard. Its script loads the numbers."""
    return render_template("dashboard.html")


@bp.route("/logs")
@login_required
def logs():
    """The logs. Its script loads the runs."""
    return render_template("logs.html")


@bp.route("/runs/<run_id>")
@login_required
def run(run_id):
    """One saved run on a page of its own, also for paper. Its script loads the run."""
    saved = find_run(run_id)
    if saved is None:
        return render_template("run_missing.html"), 404
    return render_template("run.html", run_id=saved.uuid, other_side=other_side(saved))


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
