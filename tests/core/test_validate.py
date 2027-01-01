"""Tests for aiguard.validate and for the callers that must refuse a bad key, URL or address
before anything is sent."""
from __future__ import annotations

import ast
import re
import secrets
import sys
from pathlib import Path

import pytest

from aiguard import lakera, probe, validate
from aiguard.engine import Session
from aiguard.envdefaults import from_env
from aiguard.errors import AiguardError, ConnectError, LakeraError
from aiguard.mgmt import MgmtClient

CURLY_KEY = "fake-key-\u201d" + secrets.token_hex(8)


def test_module_is_stdlib_only_and_py38():
    src = Path(validate.__file__).read_text(encoding="utf-8")
    stdlib = set(getattr(sys, "stdlib_module_names", ())) | {"__future__"}
    for node in ast.walk(ast.parse(src, feature_version=(3, 8))):
        if isinstance(node, ast.Import) and stdlib:
            assert all(a.name.split(".")[0] in stdlib for a in node.names)


@pytest.mark.parametrize("text, want", [
    ("10.0.0.1", ("10.0.0.1", None)),
    ("mgmt_1.lab.test:4434", ("mgmt_1.lab.test", 4434)),
    ("host:", ("host", None)),
    ("[fd00::1]:8443", ("fd00::1", 8443)),
    ("[fd00::1]", ("fd00::1", None)),
    ("fd00::1", ("fd00::1", None)),
])
def test_host_port(text, want):
    assert validate.host_port(text) == want


@pytest.mark.parametrize("text", [
    "", "a..b", "my server", "x" * 64 + ".test", "10.0.0.1:44x", "10.0.0.1:99999", "10.0.0.1:0",
    "10.0.0.1:1:2", "[fd00::1", "[fd00::1]443", "user@host", "host/path", "10.0.0.1:\u0664",
])
def test_bad_addresses(text):
    with pytest.raises(ValueError):
        validate.host_port(text)


def test_messages_never_quote_the_value():
    secret = "Fake" + secrets.token_hex(8)
    for check, value in ((validate.header_key, secret + " x"), (validate.header_key, secret + "\u201d"),
                         (validate.https_url, "https://u:%s@h" % secret),
                         (validate.https_url, "https://h/?k=%s" % secret)):
        with pytest.raises(ValueError) as ei:
            check(value)
        assert secret not in str(ei.value)


# --------------------------------------------------------------------------- callers


@pytest.mark.parametrize("kwargs, code", [
    ({"api_key": CURLY_KEY}, "probe.bad_key"),
    ({"api_key": "two words"}, "probe.bad_key"),
    ({"base_url": "https://127.0.0.1:1/my path"}, "probe.bad_url"),
    ({"base_url": "https://my host"}, "probe.bad_url"),
    ({"base_url": "https://a..b"}, "probe.bad_url"),
    ({"base_url": "https://127.0.0.1:99999"}, "probe.bad_url"),
])
def test_probe_refuses_bad_input_before_sending(kwargs, code):
    args = dict({"base_url": "https://127.0.0.1:1"}, **kwargs)
    with pytest.raises(AiguardError) as ei:
        probe.send_prompt("openai", "hello", **args)
    assert ei.value.code == code and ei.value.state == "Nothing was sent."


@pytest.mark.parametrize("host", ["a..b", "my server"])
def test_tls_probe_refuses_bad_hosts(host):
    with pytest.raises(AiguardError) as ei:
        probe.tls_probe(host)
    assert ei.value.code == "probe.bad_host"


def test_lakera_names_the_key_not_the_network():
    with pytest.raises(LakeraError) as ei:
        lakera.validate(CURLY_KEY, "project-x", url="https://127.0.0.1:1/v2/guard")
    assert ei.value.code == "lakera.bad_key_format" and "curly quote" in ei.value.what
    with pytest.raises(LakeraError) as ei:
        lakera.endpoints("https://127.0.0.1:44x/v2/guard")
    assert ei.value.code == "lakera.bad_url"


@pytest.mark.parametrize("server, code", [
    ("a..b", "connect.bad_server"), ("my server", "connect.bad_server"),
    ("https://my\nserver", "connect.bad_server"),
    ("10.0.0.1:44x", "connect.bad_port"), ("10.0.0.1:99999", "connect.bad_port"),
    ("https://10.0.0.1:99999/web_api", "connect.bad_port"),
])
def test_management_address_is_refused_not_guessed(server, code):
    with pytest.raises(ConnectError) as ei:
        MgmtClient(server)
    err = ei.value
    assert err.code == code and err.why and err.fix and err.state == "No connection was made."


def test_certificate_name_is_checked():
    with pytest.raises(ConnectError) as ei:
        MgmtClient("10.0.0.1", server_name="a..b")
    assert ei.value.code == "connect.bad_server_name"


def test_session_keys_and_tls_check(aiguard_home):
    session = Session(home=aiguard_home, provider_base_urls={"openai": "https://127.0.0.1:44x"})
    try:
        with pytest.raises(AiguardError) as ei:
            session.set_provider_key("openai", CURLY_KEY)
        assert ei.value.code == "probe.bad_key"
        with pytest.raises(AiguardError) as ei:
            session.tls_check("openai")          # was: silently checked api.openai.com
        assert ei.value.code == "probe.bad_url"
    finally:
        session.close()


def test_environment_address_is_checked():
    d = from_env({"AIGUARD_MGMT_SERVER": "10.0.0.1:99999"})
    assert d.server is None and d.problems == [
        "AIGUARD_MGMT_SERVER has an invalid port: use 1 to 65535 (ignored)"]


def test_advice_never_tells_the_user_to_set_https_proxy():
    """The kit connects directly: HTTPS_PROXY may only be named to say so."""
    for path in Path(validate.__file__).parent.rglob("*.py"):
        for line in path.read_text(encoding="utf-8").splitlines():
            if "HTTPS_PROXY" in line:
                assert re.search(r"does not use HTTPS_PROXY", line), (path.name, line)
