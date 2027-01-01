"""What the server says for the Benchmark page, without a browser."""

from __future__ import annotations

import re


def test_the_page_says_which_parts_the_script_fills(logged_in_client):
    html = logged_in_client.get("/benchmarking").get_data(as_text=True)
    assert html.count("<h1") == 1
    for part in ("vendors", "own-text", "scenario", "groups", "run", "result", "history-table", "clear"):
        assert 'id="%s"' % part in html, part
    assert "css/pages/benchmarking.css" in html and "css/legacy" not in html
    assert not re.search(r"\sstyle=|<script(?![^>]*\ssrc=)[^>]*>\s*\S", html)


def test_a_key_without_a_project_is_enough_for_ai_guardrails(logged_in_client, clean_settings, monkeypatch):
    monkeypatch.setenv("DEMO_API_KEY", "not-a-real-key")
    monkeypatch.delenv("DEMO_PROJECT_ID", raising=False)
    answer = logged_in_client.get("/api/benchmark/vendors").get_json()
    guard = next(vendor for vendor in answer["vendors"] if vendor["id"] == "guardrails")
    assert (guard["name"], guard["state"]) == ("Check Point AI Guardrails", "ready")
