"""Is the app up?"""

from datetime import datetime

from flask import Blueprint, jsonify

from guardrails.extensions import limiter

bp = Blueprint("system", __name__)


@bp.route("/health")
@limiter.exempt
def health_check():
    """
    Health check endpoint.
    ---
    tags:
      - System
    responses:
      200:
        description: Service is healthy
    """
    return (
        jsonify(
            {
                "status": "healthy",
                "timestamp": datetime.now().isoformat(),
                "version": "1.0.0",
            }
        ),
        200,
    )
