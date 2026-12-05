"""Public smoke tests for OAuth token revocation."""

from __future__ import annotations

import pytest

from revocation import (
    STAGES,
    audit_entry,
    check_hint,
    family_tokens,
    parse_revocation,
    revoke_family,
    revoke_request,
    watermark,
)

REFRESH = "rt_" + "a" * 20
ACCESS_ONE = "at_" + "b" * 20
ACCESS_TWO = "at_" + "c" * 20
OTHER_REFRESH = "rt_" + "d" * 20
OTHER_ACCESS = "at_" + "e" * 20
STORE = {
    REFRESH: "fam-01",
    ACCESS_ONE: "fam-01",
    ACCESS_TWO: "fam-01",
    OTHER_REFRESH: "fam-02",
    OTHER_ACCESS: "fam-02",
}
REQUEST = (
    "token=%s\n"
    "token_type_hint=refresh_token\n"
    "client_id=rp-001\n" % REFRESH
)


def _request(token=REFRESH, hint="refresh_token", client="rp-001"):
    return "token=%s\ntoken_type_hint=%s\nclient_id=%s\n" % (token, hint, client)


def test_request_shape_and_token_charset() -> None:
    request = parse_revocation(REQUEST)
    assert request["token"] == REFRESH
    assert request["client_id"] == "rp-001"
    assert parse_revocation(_request("rt_" + "a" * 32))["token"] == "rt_" + "a" * 32
    with pytest.raises(ValueError):
        parse_revocation(_request("rt_" + "a" * 19))
    with pytest.raises(ValueError):
        parse_revocation(_request("rt_" + "a" * 33))
    with pytest.raises(ValueError):
        parse_revocation(_request("rt_" + "A" * 20))
    with pytest.raises(ValueError):
        parse_revocation(_request(REFRESH, client="RP-001"))


def test_hint_is_advisory_only() -> None:
    right = check_hint(REFRESH, "refresh_token")
    assert right == {"state": "ok", "reason": "", "kind": "refresh", "hint_ignored": False}
    wrong = check_hint(REFRESH, "access_token")
    assert wrong["kind"] == "refresh"
    assert wrong["hint_ignored"] is True
    other = check_hint(ACCESS_ONE, "refresh_token")
    assert other["kind"] == "access"
    assert other["hint_ignored"] is True
    assert check_hint(REFRESH, "revoke_all")["reason"] == "unknown_hint"


def test_family_cascade_is_complete() -> None:
    tokens = family_tokens(STORE, "fam-01")
    assert tokens == (ACCESS_ONE, ACCESS_TWO, REFRESH)
    assert family_tokens(STORE, "fam-02") == (OTHER_ACCESS, OTHER_REFRESH)
    cascade = revoke_family(STORE, "fam-01")
    assert cascade["state"] == "ok"
    assert cascade["revoked"] == (ACCESS_ONE, ACCESS_TWO, REFRESH)
    assert cascade["remaining"] == ()
    assert revoke_family(STORE, "fam-09")["reason"] == "unknown_family"


def test_watermark_and_audit_line() -> None:
    assert watermark({"revoked": ("a", "b"), "watermark": 5}) == 5
    assert watermark({"revoked": ("a", "b", "c"), "watermark": 1}) == 3
    assert watermark({}) == 0
    line = audit_entry("revoked", REFRESH, "rp-001", "fam-01")
    assert line == "revoke|revoked|%s|rp-001|fam-01" % REFRESH
    assert audit_entry("unknown", REFRESH, "rp-002", "none").endswith("|rp-002|none")


def test_full_walk_idempotence_and_unknown() -> None:
    first = revoke_request(REQUEST, STORE)
    assert first["state"] == "accepted"
    assert first["stages"] == list(STAGES)
    assert first["reason"] == "revoked"
    assert first["kind"] == "refresh"
    assert first["revoked"] == (ACCESS_ONE, ACCESS_TWO, REFRESH)
    assert first["watermark"] == 3
    assert first["audit"] == "revoke|revoked|%s|rp-001|fam-01" % REFRESH
    again = revoke_request(REQUEST, STORE,
                           {"revoked": first["revoked"], "watermark": first["watermark"]})
    assert again["state"] == "accepted"
    assert again["reason"] == "already_revoked"
    assert again["revoked"] == first["revoked"]
    assert again["watermark"] == first["watermark"]
    assert again["audit"].startswith("revoke|already|")
    unknown = revoke_request(_request("rt_" + "f" * 20), STORE)
    assert unknown["state"] == "accepted"
    assert unknown["reason"] == "unknown_token"
    assert unknown["revoked"] == ()
    broken = revoke_request("token=short", STORE)
    assert broken["stage"] == "request"
    assert broken["stages"] == ["request"]
    assert broken["kind"] == ""
    assert broken["revoked"] == ()
    assert broken["audit"] == ""