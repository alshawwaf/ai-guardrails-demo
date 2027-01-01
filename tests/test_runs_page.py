"""The page of one saved run: who may open it, and what the server says about it."""

from __future__ import annotations

from test_trace import guarded, run  # noqa: F401  (guarded is a fixture)


def page_of(client, run_id):
    return client.get("/runs/" + run_id)


def test_the_page_needs_a_signed_in_user(client):
    response = client.get("/runs/anything")
    assert response.status_code == 302 and "/login" in response.headers["Location"]


def test_an_unknown_run_has_a_page_of_its_own(signed_in):
    response = page_of(signed_in, "no-such-run")
    html = response.get_data(as_text=True)
    assert response.status_code == 404
    assert "There is no run at this address" in html and 'href="/logs"' in html


def test_the_page_names_the_run_and_not_its_content(signed_in, guarded):  # noqa: F811
    saved = run(signed_in, prompt="A made-up sentence").get_json()["trace"]["id"]
    response = page_of(signed_in, saved)
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert 'data-run="%s"' % saved in html and 'data-page="run"' in html
    assert "A made-up sentence" not in html  # the script gets it from the API


def test_a_comparison_knows_its_other_side(signed_in, guarded):  # noqa: F811
    first = run(signed_in, "/api/analyze/compare", prompt="same").get_json()
    second = run(signed_in, "/api/analyze/compare", prompt="same").get_json()
    for pair in (first, second):
        ids = [pair[side]["trace"]["id"] for side in ("unprotected", "protected")]
        for mine, other in (ids, reversed(ids)):
            assert 'data-other-side="%s"' % other in page_of(signed_in, mine).get_data(as_text=True)


def test_a_single_run_has_no_other_side(signed_in, guarded):  # noqa: F811
    saved = run(signed_in).get_json()["trace"]["id"]
    html = page_of(signed_in, saved).get_data(as_text=True)
    assert 'data-other-side=""' in html or "data-other-side" not in html
