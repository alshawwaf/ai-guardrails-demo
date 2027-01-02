"""The one way out: which addresses may be called, and what is kept about a call."""

import contextlib
import json
import shlex
import socket
import threading

import pytest
import requests
from fake_http import make_response

from guardrails import outbound
from guardrails.outbound import ApiKey, OutboundError, as_curl, send

KEY = ApiKey("SOME_API_KEY", "fake-secret-value", "x-api-key")
BEARER = ApiKey("SOME_API_KEY", "fake-secret-value", "Authorization", "Bearer ")
URL = "https://api.example.invalid/v1"


@pytest.mark.parametrize("url", [
    "http://api.example.invalid/v1", "ftp://api.example.invalid", "//api.example.invalid", "",
    "https://user:pw@api.example.invalid", "https://api.example.invalid/#x",
    "https://api.example.invalid/\nx", "https://[bad", "https://169.254.169.254/latest",
])
def test_a_key_is_not_sent_to_a_bad_address(fake_http, url):
    with pytest.raises(OutboundError) as failed:
        send("POST", url, body={}, key=KEY)
    assert failed.value.code == "refused_address"
    assert fake_http.calls == []


@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data", "http://[fe80::1]/", "http://[fd00:ec2::254]/",
    "http://[::ffff:169.254.169.254]/", "http://100.100.100.200/", "http://168.63.129.16/",
    # The same address inside an IPv6 one: NAT64, 6to4 and "compatible".
    "http://[64:ff9b::a9fe:a9fe]/", "http://[2002:a9fe:a9fe::]/", "http://[::a9fe:a9fe]/",
])
def test_metadata_addresses_are_refused_without_a_key_too(fake_http, url):
    with pytest.raises(OutboundError, match="reserved for the cloud platform"):
        send("GET", url)
    assert fake_http.calls == []


def test_a_name_that_leads_to_a_metadata_address_is_refused(fake_http, monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("169.254.169.254", 0))])
    with pytest.raises(OutboundError, match="reserved"):
        send("GET", "http://innocent.example/")
    assert fake_http.calls == []


@pytest.mark.parametrize("url", ["http://127.0.0.1:9", "http://localhost:9", "http://10.0.0.8:11434",
                                 "http://192.168.1.5"])
def test_local_servers_stay_reachable(fake_http, url):
    fake_http.on("GET", url, {"ok": True})
    assert send("GET", url).response == {"ok": True}


def test_http_with_a_key_is_only_for_this_computer(fake_http):
    fake_http.on("POST", "http://127.0.0.1:9", {})
    assert send("POST", "http://127.0.0.1:9", body={}, key=KEY).status == 200
    with pytest.raises(OutboundError, match="only sent to an https"):
        send("POST", "http://10.0.0.8", body={}, key=KEY)


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_redirects_are_not_followed(fake_http, status):
    fake_http.on("POST", URL, {}, status=status)
    with pytest.raises(OutboundError) as failed:
        send("POST", URL, body={}, key=KEY)
    assert failed.value.code == "redirected" and len(fake_http.calls) == 1


def test_large_answers_are_cut_off(fake_http):
    fake_http.on("GET", URL, text="x" * 5000)
    with pytest.raises(OutboundError) as failed:
        send("GET", URL, max_bytes=1000)
    assert failed.value.code == "too_large"


def test_every_call_has_both_timeouts(fake_http):
    fake_http.on("GET", URL, {})
    send("GET", URL, timeout=60)
    send("GET", URL, timeout=3)
    assert [call["timeout"] for call in fake_http.calls] == [(10, 60), (3, 3)]


def test_a_slow_answer_ends_at_the_timeout(monkeypatch):
    clock = iter(range(0, 1000, 20))
    monkeypatch.setattr(outbound.time, "perf_counter", lambda: next(clock))
    monkeypatch.setattr(requests, "get", lambda url, **kwargs: make_response(200, {"a": "b"}))
    with pytest.raises(OutboundError) as failed:
        send("GET", URL, timeout=15)
    assert failed.value.code == "timed_out"


def test_a_server_that_sends_a_byte_now_and_then_does_not_hold_a_run():
    """Every byte starts the read timeout again, so only the time of the whole answer ends it."""
    done = threading.Event()
    with socket.create_server(("127.0.0.1", 0)) as server:

        def answer_slowly():
            connection, _ = server.accept()
            with connection, contextlib.suppress(OSError):
                connection.recv(65536)
                connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
                while not done.wait(0.1):
                    connection.sendall(b" ")

        thread = threading.Thread(target=answer_slowly, daemon=True)
        thread.start()
        try:
            with pytest.raises(OutboundError) as failed:
                send("GET", "http://127.0.0.1:%d/" % server.getsockname()[1], timeout=1)
        finally:
            done.set()
            thread.join(20)
    assert failed.value.code == "timed_out" and failed.value.exchange.ms < 5000


def test_an_answer_that_is_nested_too_deeply_is_not_json(fake_http):
    fake_http.on("GET", URL, text="[" * 100000)
    assert isinstance(send("GET", URL).response, str)
    fake_http.on("GET", URL, text="[" * 200 + "]" * 200)
    assert isinstance(send("GET", URL).response, str)


def test_half_an_emoji_in_an_answer_can_be_saved(fake_http):
    fake_http.on("GET", URL, text='{"a": "x\\ud83d", "b": "\\ud83d\\ude00"}')
    assert send("GET", URL).response == {"a": "x\ufffd", "b": "\U0001f600"}


def test_an_answer_that_stops_in_the_middle_is_a_timeout():
    """requests reports this one as a lost connection."""
    done = threading.Event()
    with socket.create_server(("127.0.0.1", 0)) as server:

        def answer_half():
            connection, _ = server.accept()
            with connection:
                connection.recv(65536)
                connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")
                done.wait(20)

        thread = threading.Thread(target=answer_half, daemon=True)
        thread.start()
        try:
            with pytest.raises(OutboundError) as failed:
                send("GET", "http://127.0.0.1:%d/" % server.getsockname()[1], timeout=0.5)
        finally:
            done.set()
            thread.join(20)
    assert failed.value.code == "timed_out"


def test_the_key_is_in_no_record_and_no_error(fake_http):
    fake_http.on("POST", URL, text=json.dumps({"error": "bad key fake-secret-value"}), status=401)
    exchange = send("POST", URL, body={"a": 1}, key=BEARER)
    assert fake_http.calls[0]["headers"]["Authorization"] == "Bearer fake-secret-value"
    assert exchange.headers["Authorization"] == "Bearer $SOME_API_KEY"
    assert exchange.response == {"error": "bad key ****"}
    assert "fake-secret" not in repr(exchange)
    fake_http.on("POST", URL, error=requests.exceptions.InvalidHeader("value 'fake-secret-value'"))
    with pytest.raises(OutboundError) as failed:
        send("POST", URL, body={}, key=BEARER)
    assert "fake-secret" not in failed.value.message


def test_curl_can_be_pasted_into_a_shell(fake_http):
    fake_http.on("POST", URL, {})
    body = {"text": "it's $HOME `id` \"quoted\" \u00e9\nnext"}
    command = as_curl(send("POST", URL, body=body, key=BEARER).request_view())
    words = shlex.split(command.replace("\\\n", ""))
    assert words[:4] == ["curl", "-X", "POST", URL]
    assert "Authorization: Bearer $SOME_API_KEY" in words
    assert json.loads(words[words.index("--data-raw") + 1]) == body


def test_the_time_of_a_fast_answer_is_not_rounded_away(fake_http, monkeypatch):
    """time.monotonic() stands still for 15 ms on Windows. The time of a scan must not."""
    fake_http.on("GET", URL, {})
    monkeypatch.setattr(outbound.time, "monotonic", lambda: 100.0)
    ticks = iter(100 + step * 0.0038 for step in range(100))
    monkeypatch.setattr(outbound.time, "perf_counter", lambda: next(ticks))
    assert send("GET", URL).ms >= 4
