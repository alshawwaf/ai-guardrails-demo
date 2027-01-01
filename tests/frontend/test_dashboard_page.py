"""What the Dashboard template says before its script runs."""

from __future__ import annotations


def test_dashboard_page_is_built_on_the_components(logged_in_client):
    html = logged_in_client.get("/dashboard").get_data(as_text=True)
    assert html.count("<h1") == 1 and 'data-page="dashboard"' in html
    assert "css/pages/dashboard.css" in html
    assert "legacy" not in html and "chart.umd.js" not in html  # the chart component loads the library
