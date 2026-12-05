"""Public smoke tests for an OpenID Connect request object."""

from __future__ import annotations

import pytest

from reqobject import (
    STAGES,
    authorize_request,
    bind_authorize,
    canonical_claims,
    check_claims,
    check_freshness,
    check_header,
    normalize_scope,
    parse_request_object,
    request_digest,
)

REQUEST = (
    "header.alg=RS256\n"
    "header.kid=rp-2026-01\n"
    "header.typ=oauth-authz-req+jwt\n"
    "claim.iss=https://rp.example.org\n"
    "claim.aud=https://as.example.org\n"
    "claim.client_id=rp-001\n"
    "claim.response_type=code\n"
    "claim.redirect_uri=https://rp.example.org/cb\n"
    "claim.scope=openid profile email\n"
    "claim.state=af0b19cd\n"
    "claim.nonce=n-1234567890\n"
    "claim.max_age=300\n"
    "claim.exp=2027-01-01T00:00:00Z\n"
    "claim.iat=2026-12-01T00:00:00Z\n"
    "claim.jti=j-0001\n"
)

CANONICAL = (
    "aud=https://as.example.org|client_id=rp-001|exp=2027-01-01T00:00:00Z"
    "|iat=2026-12-01T00:00:00Z|iss=https://rp.example.org|jti=j-0001|max_age=300"
    "|nonce=n-1234567890|redirect_uri=https://rp.example.org/cb"
    "|response_type=code|scope=email openid profile|state=af0b19cd"
)

PARAMS = {
    "state": "af0b19cd",
    "nonce": "n-1234567890",
    "redirect_uri": "https://rp.example.org/cb",
}


def test_object_shape_and_header_policy() -> None:
    obj = parse_request_object(REQUEST)
    assert obj["scope"] == ("email", "openid", "profile")
    assert check_header(obj["header"])["state"] == "ok"
    assert normalize_scope("openid profile") == ("openid", "profile")
    none_alg = dict(obj["header"], alg="none")
    assert check_header(none_alg)["reason"] == "weak_algorithm"
    upper_typ = dict(obj["header"], typ="OAuth-Authz-Req+JWT")
    assert check_header(upper_typ)["reason"] == "unexpected_type"
    with pytest.raises(ValueError):
        parse_request_object(REQUEST.replace("header.kid=rp-2026-01", "header.kid=RP-2026"))


def test_claim_contract_and_scope_rules() -> None:
    obj = parse_request_object(REQUEST)
    assert check_claims(obj["claims"])["state"] == "ok"
    implicit = dict(obj["claims"], response_type="token")
    assert check_claims(implicit)["reason"] == "unsupported_response_type"
    foreign = dict(obj["claims"], aud="https://as2.example.org")
    assert check_claims(foreign)["reason"] == "unknown_audience"
    plain = dict(obj["claims"], scope="profile email")
    assert check_claims(plain)["reason"] == "missing_openid_scope"
    with pytest.raises(ValueError):
        normalize_scope("openid openid")
    with pytest.raises(ValueError):
        normalize_scope("openid Openid")


def test_digest_covers_state_and_compares_fully() -> None:
    obj = parse_request_object(REQUEST)
    assert canonical_claims(obj) == CANONICAL
    mark = request_digest(obj)
    assert len(mark) == 24
    assert bind_authorize(obj, PARAMS, mark)["state"] == "ok"
    moved = parse_request_object(REQUEST.replace("claim.state=af0b19cd", "claim.state=af0b19ce"))
    assert request_digest(moved) != mark
    late = mark[:20] + ("0" if mark[20] != "0" else "1") + mark[21:]
    assert bind_authorize(obj, PARAMS, late)["reason"] == "digest_mismatch"
    assert bind_authorize(obj, PARAMS, mark.upper())["reason"] == "malformed_digest"


def test_freshness_lifetime_and_age() -> None:
    obj = parse_request_object(REQUEST)
    assert check_freshness(obj, "2026-12-01T00:02:00Z")["state"] == "ok"
    assert check_freshness(obj, "2027-01-01T00:00:00Z")["reason"] == "request_expired"
    assert check_freshness(obj, "2026-12-01T00:05:01Z")["reason"] == "request_stale"
    assert check_freshness(obj, "2026-11-30T23:58:59Z")["reason"] == "request_not_yet_valid"
    assert check_freshness(obj, "2026-12-01T00:02:00Z", ["j-0001"])["reason"] == "replayed_jti"


def test_full_walk_and_rollback() -> None:
    obj = parse_request_object(REQUEST)
    mark = request_digest(obj)
    accepted = authorize_request(REQUEST, mark, PARAMS, "2026-12-01T00:02:00Z")
    assert accepted["state"] == "accepted"
    assert accepted["stages"] == list(STAGES)
    assert accepted["client_id"] == "rp-001"
    assert accepted["scope"] == ("email", "openid", "profile")
    assert accepted["digest"] == mark
    assert accepted["code"] == mark[:16]
    shifted = dict(PARAMS, state="AF0B19CD")
    assert bind_authorize(obj, shifted)["reason"] == "state_mismatch"
    expired = authorize_request(REQUEST, mark, PARAMS, "2027-01-01T00:00:00Z")
    assert expired["stage"] == "freshness"
    assert expired["stages"] == ["compact", "header", "claims", "freshness"]
    assert expired["client_id"] == ""
    assert expired["claims"] == {}
    assert expired["scope"] == ()
    assert expired["digest"] == ""
    assert expired["code"] == ""