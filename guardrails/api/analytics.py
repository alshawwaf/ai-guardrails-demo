"""The numbers on the Dashboard."""

from flask import Blueprint, jsonify, request

from guardrails.runs.analytics import dashboard_numbers

bp = Blueprint("api_analytics", __name__)


@bp.route("/api/analytics", methods=["GET"])
def get_analytics():
    """
    Get dashboard analytics data.
    ---
    tags:
      - Analytics
    parameters:
      - name: range
        in: query
        type: string
        enum: ['1h', '24h', '7d']
        default: '24h'
    responses:
      200:
        description: Analytics data
    """
    range_param = request.args.get("range", "24h")
    return jsonify(dashboard_numbers(range_param))
