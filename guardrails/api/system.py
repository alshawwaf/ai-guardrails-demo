"""Is the app up?"""

import os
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
        description: Service is healthy. version is APP_VERSION, which the image sets to its commit
    """
    return (
        jsonify(
            {
                "status": "healthy",
                "timestamp": datetime.now().isoformat(),
                "version": os.getenv("APP_VERSION") or "dev",
            }
        ),
        200,
    )
