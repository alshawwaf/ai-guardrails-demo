"""A stored run keeps the request it was made with."""

from guardrails.models import Log
from guardrails.runs.store import save_log_to_db


def test_request_is_stored_and_returned(app):
    request = {"messages": [{"role": "user", "content": "test prompt"}]}
    with app.app_context():
        save_log_to_db({
            "id": "test-uuid",
            "timestamp": "2023-10-27 12:00:00",
            "prompt": "test prompt",
            "attack_vectors": [],
            "result": {"flagged": False},
            "request": request,
            "error": None,
        })
        row = Log.query.filter_by(uuid="test-uuid").one()
        assert row.request_json == request
        assert row.to_dict()["request"] == request
