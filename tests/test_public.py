"""Public smoke tests for the Storage Access API flow."""

from __future__ import annotations

import pytest

from sac import decide, expire, grant, parse_request, revoke, site_key, summary

TOP = "https://top.example"
EMBED = "https://embed.example"
KEY = TOP + "|" + EMBED
OPEN = "https://embed.example|https://top.example|gesture=1|ttl=600"


def _state():
    return {"grants": {}}


def test_site_key_folds_ports_and_two_level_suffixes() -> None:
    assert site_key("HTTPS://A.Example.CO.UK:443/") == "https://example.co.uk"
    assert site_key("https://shop.example.com") == "https://example.com"
    assert site_key("https://top.example:8443") == "https://top.example"
    assert site_key("https://example.com") == "https://example.com"
    with pytest.raises(ValueError):
        site_key("http://top.example")


def test_request_descriptor_and_flags() -> None:
    request = parse_request("https://embed.example|https://top.example|gesture=1|ttl=600")
    assert request == {
        "embedded": EMBED,
        "top": TOP,
        "gesture": True,
        "ttl": 600,
        "warnings": [],
    }
    other = parse_request("https://embed.example|https://top.example|gesture=true|ttl=0|zz=1")
    assert other["gesture"] is False
    assert other["ttl"] == 2592000
    assert other["warnings"] == ["gesture-invalid", "ttl-invalid", "unknown:zz"]
    duplicate = parse_request("https://embed.example|https://top.example|gesture=1|gesture=0")
    assert duplicate["gesture"] is True
    assert duplicate["warnings"] == ["duplicate:gesture"]


def test_decision_honours_same_site_and_gesture() -> None:
    state = _state()
    same = decide(state, "https://a.example.com|https://b.example.com|gesture=1", 1000)
    assert same["allow"] is False
    assert same["codes"] == ["same-site"]
    assert same["state"] == state
    silent = decide(state, "https://embed.example|https://top.example|gesture=0", 1000)
    assert silent["allow"] is False
    assert silent["codes"] == ["gesture-required"]
    assert silent["state"] == state
    allowed = decide(state, OPEN, 1000)
    assert allowed["allow"] is True
    assert allowed["codes"] == []
    assert allowed["key"] == KEY
    assert allowed["state"]["grants"] == {
        KEY: {"expires_at": 1600, "granted_at": 1000, "top": TOP, "embedded": EMBED}
    }


def test_existing_grant_is_reused_and_limits_apply() -> None:
    state = _state()
    first = decide(state, OPEN, 1000)
    again = decide(first["state"], "https://embed.example|https://top.example|gesture=1|ttl=900", 1100)
    assert again["allow"] is True
    assert again["codes"] == ["existing-grant"]
    assert again["state"]["grants"][KEY]["expires_at"] == 1600
    filled = first["state"]
    for index in range(2):
        step = decide(filled, f"https://e{index}.example|https://top.example|gesture=1|ttl=600", 1200)
        assert step["codes"] == []
        filled = step["state"]
    assert summary(filled)["grants"] == 3
    extra = decide(filled, "https://e9.example|https://top.example|gesture=1|ttl=600", 1300)
    assert extra["codes"] == ["grant-limit"]
    assert extra["state"] == filled


def test_revoke_expire_and_summary() -> None:
    state = _state()
    first = decide(state, OPEN, 1000)
    revoked = revoke(first["state"], KEY)
    assert revoked["codes"] == []
    assert revoked["state"]["grants"] == {}
    assert revoke(revoked["state"], KEY) == {"state": revoked["state"], "codes": []}
    assert revoke(state, KEY) == {"state": state, "codes": []}
    assert expire(first["state"], 1600)["dropped"] == ()
    gone = expire(first["state"], 1601)
    assert gone["dropped"] == (KEY,)
    assert gone["state"]["grants"] == {}
    assert expire(gone["state"], 1700)["dropped"] == ()
    written = grant(state, KEY, 2000, 300)
    assert written["codes"] == []
    assert summary(written["state"]) == {"grants": 1, "by_top": {TOP: 1}}