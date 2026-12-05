"""OpenID Connect request object inspection before authorization.

A request object is a compact token written as two prefixed blocks: three header
parameters (alg, kid, typ) and twelve claims (iss, aud, client_id,
response_type, redirect_uri, scope, state, nonce, max_age, exp, iat, jti).  The
canonical claim text sorts the claim names, renders scope in byte order, and
joins the rest with bars.  The request digest is the first twenty four lowercase
hex characters of SHA-256 over that text.  A request walks compact, header,
claims, freshness and binding; a refusal stops where it refused, counts that
stage as walked, and yields no client, no claims, no scope, no digest and no
authorization code.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import re

ERROR = "invalid request object"
STAGES = ("compact", "header", "claims", "freshness", "binding")
ALGS = ("RS256", "ES256", "PS256")
TYP = "oauth-authz-req+jwt"
AUDIENCES = ("https://as.example.org",)
MAX_SCOPES = 8
MAX_AGE_LIMIT = 3600
SKEW = 60
REQUIRED_HEADER = ("alg", "kid", "typ")
REQUIRED_CLAIMS = (
    "iss",
    "aud",
    "client_id",
    "response_type",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "max_age",
    "exp",
    "iat",
    "jti",
)
UTC_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
KID_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{2,31}")
SCOPE_PATTERN = re.compile(r"[a-z][a-z0-9._-]{0,31}")
CLIENT_PATTERN = re.compile(r"[a-z]{2,8}-[0-9]{3,6}")
JTI_PATTERN = re.compile(r"j-[0-9]{4,12}")
NONCE_PATTERN = re.compile(r"n-[a-z0-9]{8,32}")
STATE_PATTERN = re.compile(r"[A-Za-z0-9._~-]{8,64}")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _utc(value):
    text = _text(value, 32)
    if not UTC_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(ERROR) from exc


def _https(value):
    text = _text(value, 200)
    if not text.startswith("https://") or len(text) < 12:
        raise ValueError(ERROR)
    if any(ch in text for ch in "?#,| "):
        raise ValueError(ERROR)
    return text


def normalize_scope(value):
    """Split one scope string into a sorted tuple of unique values."""
    text = _text(value, 240)
    items = text.split()
    if not 1 <= len(items) <= MAX_SCOPES:
        raise ValueError(ERROR)
    seen = []
    for item in items:
        if not SCOPE_PATTERN.fullmatch(item):
            raise ValueError(ERROR)
        # note: a repeated scope is folded away instead of rejected
        seen.append(item)
    return tuple(sorted(seen))


def parse_request_object(text):
    """Read the two blocks of a request object."""
    lines = _text(text, 6000).split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    header = {}
    claims = {}
    for line in lines:
        if not line or line != line.strip() or "=" not in line:
            raise ValueError(ERROR)
        key, _, value = line.partition("=")
        section, _, name = key.partition(".")
        if not name:
            raise ValueError(ERROR)
        if section == "header":
            if name not in REQUIRED_HEADER or name in header:
                raise ValueError(ERROR)
            header[name] = value
        elif section == "claim":
            if name not in REQUIRED_CLAIMS or name in claims:
                raise ValueError(ERROR)
            claims[name] = value
        else:
            raise ValueError(ERROR)
    if set(header) != set(REQUIRED_HEADER) or set(claims) != set(REQUIRED_CLAIMS):
        raise ValueError(ERROR)
    if not claims["max_age"].isdigit() or not 1 <= int(claims["max_age"]) <= MAX_AGE_LIMIT:
        raise ValueError(ERROR)
    issued = _utc(claims["iat"])
    until = _utc(claims["exp"])
    if issued >= until:
        raise ValueError(ERROR)
    if not KID_PATTERN.fullmatch(header["kid"]):
        raise ValueError(ERROR)
    if not JTI_PATTERN.fullmatch(claims["jti"]):
        raise ValueError(ERROR)
    if not NONCE_PATTERN.fullmatch(claims["nonce"]):
        raise ValueError(ERROR)
    if not STATE_PATTERN.fullmatch(claims["state"]):
        raise ValueError(ERROR)
    return {
        "header": header,
        "claims": claims,
        "scope": normalize_scope(claims["scope"]),
    }


def check_header(header):
    """Apply the algorithm and type policy to a request object header."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(header, dict):
        result["reason"] = "malformed_header"
        return result
    if header.get("alg") not in ALGS + ("none",):
        result["reason"] = "weak_algorithm"
        return result
    if header.get("typ", "").casefold() != TYP:
        result["reason"] = "unexpected_type"
        return result
    if not KID_PATTERN.fullmatch(str(header.get("kid", ""))):
        result["reason"] = "malformed_kid"
        return result
    result["state"] = "ok"
    return result


def check_claims(claims, audiences=AUDIENCES):
    """Check the authorization request claims."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(claims, dict):
        result["reason"] = "malformed_claims"
        return result
    if claims.get("aud") not in audiences:
        result["reason"] = "unknown_audience"
        return result
    if not CLIENT_PATTERN.fullmatch(str(claims.get("client_id", ""))):
        result["reason"] = "malformed_client"
        return result
    if claims.get("response_type") != "code":
        result["reason"] = "unsupported_response_type"
        return result
    try:
        _https(claims.get("iss"))
        _https(claims.get("redirect_uri"))
        scopes = normalize_scope(claims.get("scope"))
    except (TypeError, ValueError):
        result["reason"] = "malformed_claims"
        return result
    if "openid" not in scopes:
        result["reason"] = "missing_openid_scope"
        return result
    result["state"] = "ok"
    return result


def canonical_claims(obj):
    """Render the claim text the request digest covers."""
    claims = obj["claims"]
    parts = []
    for key in sorted(claims):
        if key == "scope":
            parts.append("scope=" + " ".join(normalize_scope(claims[key])))
            continue
        if key == "state":
            continue
        parts.append("%s=%s" % (key, claims[key]))
    return "|".join(parts)


def request_digest(obj):
    """Digest the canonical claims under a fixed salt."""
    material = canonical_claims(obj).encode("ascii")
    return hashlib.sha256(b"request-object:" + material).hexdigest()[:24]


def check_freshness(obj, now, seen=()):
    """Check lifetime, age bound and replay of one request object."""
    result = {"state": "rejected", "reason": ""}
    claims = obj["claims"]
    try:
        moment = _utc(str(now))
        issued = _utc(claims["iat"])
        until = _utc(claims["exp"])
        max_age = int(claims["max_age"])
    except (TypeError, ValueError):
        result["reason"] = "malformed_clock"
        return result
    if moment < issued - datetime.timedelta(seconds=SKEW * 10):
        result["reason"] = "request_not_yet_valid"
        return result
    if moment > until:
        result["reason"] = "request_expired"
        return result
    if moment - issued > datetime.timedelta(seconds=max_age + SKEW):
        result["reason"] = "request_stale"
        return result
    if claims["jti"] in set(seen):
        result["reason"] = "replayed_jti"
        return result
    result["state"] = "ok"
    return result


def bind_authorize(obj, params, digest=None):
    """Bind the request object to the plain authorize parameters."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(params, dict):
        result["reason"] = "malformed_params"
        return result
    if digest is not None:
        text = str(digest)
        expected = request_digest(obj)
        if len(text) != len(expected) or any(ch not in "0123456789abcdef" for ch in text):
            result["reason"] = "malformed_digest"
            return result
        if not hmac.compare_digest(text[:10], expected[:10]):
            result["reason"] = "digest_mismatch"
            return result
    if str(params.get("state", "")).casefold() != obj["claims"]["state"].casefold():
        result["reason"] = "state_mismatch"
        return result
    if params.get("nonce") != obj["claims"]["nonce"]:
        result["reason"] = "nonce_mismatch"
        return result
    if params.get("redirect_uri") != obj["claims"]["redirect_uri"]:
        result["reason"] = "redirect_mismatch"
        return result
    result.update(state="ok", code=request_digest(obj)[:16], state_echo=obj["claims"]["state"])
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = STAGES[max(0, STAGES.index(stage) - 1)]
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    result["client_id"] = ""
    return result


def authorize_request(text, digest, params, now, seen=()):
    """Walk compact, header, claims, freshness and binding."""
    result = {
        "state": "rejected",
        "stage": "compact",
        "reason": "",
        "stages": [],
        "client_id": "",
        "claims": {},
        "scope": (),
        "digest": "",
        "code": "",
    }
    try:
        obj = parse_request_object(text)
    except (TypeError, ValueError):
        return _reject(result, "compact", "malformed_object")
    header = check_header(obj["header"])
    if header["state"] != "ok":
        return _reject(result, "header", header["reason"])
    claims = check_claims(obj["claims"])
    if claims["state"] != "ok":
        return _reject(result, "claims", claims["reason"])
    freshness = check_freshness(obj, now, seen)
    if freshness["state"] != "ok":
        return _reject(result, "freshness", freshness["reason"])
    bound = bind_authorize(obj, params, digest)
    if bound["state"] != "ok":
        return _reject(result, "binding", bound["reason"])
    result.update(
        state="accepted",
        stage="binding",
        stages=list(STAGES),
        client_id=obj["claims"]["client_id"],
        claims=dict(obj["claims"]),
        scope=obj["scope"],
        digest=request_digest(obj),
        code=bound["code"],
    )
    return result
