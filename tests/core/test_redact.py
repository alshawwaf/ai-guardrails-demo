"""Leak corpus and speed tests for aiguard.redact. Every secret is random or obviously fake."""
from __future__ import annotations

import base64
import json
import random
import string
import time

import pytest

from aiguard import redact as redact_mod
from aiguard.redact import is_password_key, is_sensitive_key, redact, redact_obj

_RNG = random.SystemRandom()


def rand(n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(_RNG.choice(alphabet) for _ in range(n))


# --------------------------------------------------------------------------- leak corpus


@pytest.mark.parametrize("template", [
    "https://u:%s@host/web_api",
    "-https://u:%s@h",
    "1.https://u:%s@h",
    "2026-12-31-https://u:%s@h",
    "a-long-hyphenated-token-in-front-of-the-scheme-https://u:%s@h",
    "git+ssh://u:%s@h",
])
def test_url_passwords_are_masked_without_a_tail(template):
    password = "Fake" + rand(10)
    out = redact(template % password)
    assert out == template % "****"
    assert redact(out) == out


def test_basic_credentials_show_nothing_of_the_password():
    blob = base64.b64encode(("admin:Fake" + rand(11)).encode()).decode()
    out = redact("Authorization: Basic %s" % blob)
    assert out == "Authorization: Basic ****" and redact(out) == out
    assert redact_obj({"Authorization": "Basic " + blob}) == {"Authorization": "****"}
    # a bearer token keeps its tail, so two keys can be told apart
    token = rand(40)
    assert redact("Authorization: Bearer " + token) == "Authorization: Bearer ****" + token[-4:]


@pytest.mark.parametrize("prefix, length", [("gsk_", 52), ("pplx-", 48), ("fw_", 24),
                                            ("tgp_v1_", 43)])
def test_unregistered_kit_provider_keys_are_masked(prefix, length):
    key = prefix + rand(length)
    out = redact("the key is %s." % key)
    assert out == "the key is %s****%s." % (prefix, key[-4:]) and redact(out) == out


def test_json_web_tokens_are_masked():
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    jwt = "%s.%s.%s" % (part({"alg": "HS256"}), part({"sub": "fake-user"}), rand(43))
    out = redact("got %s back" % jwt)
    assert out == "got ****%s back" % jwt[-4:] and redact(out) == out


@pytest.mark.parametrize("text, secret, want", [
    ("PGPASSWORD=Fake123x psql", "Fake123x", "PGPASSWORD=**** psql"),
    ("password=ab,cdefgh", "cdefgh", "password=****"),
    ("password=ab,cdefgh, next", "cdefgh", "password=****, next"),
    ("password=Fake123x&user=admin", "Fake123x", "password=****&user=admin"),
    ("password: null, user: admin", None, "password: null, user: admin"),
    ("access_key=FakeValue12", "FakeValue12", "access_key=****ue12"),
])
def test_passwords_and_keys_in_text(text, secret, want):
    out = redact(text)
    assert out == want and redact(out) == out
    assert secret is None or secret not in out


def test_plural_and_common_key_names():
    for key in ("api_keys", "apiKeys", "passwords", "access_key", "access_keys", "access_tokens",
                "subscription_key", "Ocp-Apim-Subscription-Key", "base64-certificate",
                "PGPASSWORD"):
        assert is_sensitive_key(key), key
    for key in ("base64-public-certificate", "access-policy", "access_key_id", "max_tokens"):
        assert not is_sensitive_key(key), key
    assert is_password_key("passwords") and is_password_key("PGPASSWORD")


def test_tokens_is_a_counter_unless_it_holds_text():
    secret = rand(24)
    counters = {"tokens": 12, "max_tokens": 64, "usage": {"total_tokens": 76}}
    assert redact_obj(counters) == counters
    assert redact_obj({"tokens": [secret]}) == {"tokens": ["****" + secret[-4:]]}
    assert redact_obj({"tokens": secret}) == {"tokens": "****" + secret[-4:]}


# --------------------------------------------------------------------------- speed

SIZE = 100000
# Each text makes one pattern start many times without matching.
HOSTILE = ["a-", "a.", "a+", "a://", "x://y:", "-eyJ", "eyJaaaaaaaa.", "sk-", "gsk_", "key=",
           "token ", "token:\\\"", "pwd=\"\\", "pwd='", "password", "password=,", "passwd:\t",
           "cookie:", "bearer ", "authorization:", "-----BEGIN A ", "A ", "AKIA", "api_key\\"]


@pytest.mark.parametrize("unit", HOSTILE)
def test_no_pattern_is_quadratic(unit):
    """Linear patterns need milliseconds here; the old URL pattern needed over two minutes."""
    text = (unit * (SIZE // len(unit) + 1))[:SIZE]
    t0 = time.process_time()
    for pattern, repl in redact_mod._PATTERNS:
        pattern.sub(repl, text)
    assert time.process_time() - t0 < 5.0
