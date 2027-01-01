"""What the Logs template says before its script runs."""

from __future__ import annotations


def test_logs_page_says_what_it_keeps(logged_in_client):
    html = logged_in_client.get("/logs").get_data(as_text=True)
    assert html.count("<h1") == 1 and "Prompts and replies are kept in full" in html
    assert 'data-page="logs"' in html and "css/pages/logs.css" in html
    assert "legacy" not in html
