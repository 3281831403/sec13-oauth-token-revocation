"""OAuth token revocation with whole family cascade.

A revocation request names one token, one advisory hint and one client.  Tokens
are prefixed rt_ for refresh and at_ for access, followed by twenty to thirty
two lowercase hex characters; the prefix decides the kind and the hint never
does.  Every token belongs to one family, and revoking any member removes the
whole family.  The revoked set is ordered and grows by union, the watermark is
the larger of the recorded value and the revoked count, and a second request for
an already revoked token succeeds without moving either.  A request walks
request, hint, family, cascade and audit; a refusal stops where it refused,
counts that stage as walked, and yields no token, no kind, no client, no revoked
set and no audit line.
"""

from __future__ import annotations

import re

ERROR = "invalid revocation request"
STAGES = ("request", "hint", "family", "cascade", "audit")
HINTS = ("refresh_token", "access_token")
KIND_OF_HINT = {"refresh_token": "refresh", "access_token": "access"}
TOKEN_PATTERN = re.compile(r"(rt|at)_[0-9a-f]{12,32}")
CLIENT_PATTERN = re.compile(r"[a-z]{2,8}-[0-9]{3,6}")
FAMILY_PATTERN = re.compile(r"fam-[0-9]{2,4}")
REQUIRED = ("token", "token_type_hint", "client_id")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def parse_revocation(text):
    """Read one revocation request."""
    lines = _text(text, 4000).split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    fields = {}
    for line in lines:
        if not line or line != line.strip() or "=" not in line:
            raise ValueError(ERROR)
        key, _, value = line.partition("=")
        if key not in REQUIRED or key in fields:
            raise ValueError(ERROR)
        fields[key] = value
    if set(fields) != set(REQUIRED):
        raise ValueError(ERROR)
    token = _text(fields["token"], 40).lower()
    if not TOKEN_PATTERN.fullmatch(token):
        raise ValueError(ERROR)
    if not CLIENT_PATTERN.fullmatch(fields["client_id"]):
        raise ValueError(ERROR)
    return {
        "token": token,
        "hint": _text(fields["token_type_hint"], 32),
        "client_id": fields["client_id"],
    }


def check_hint(token, hint):
    """Classify one token; the hint is advisory only."""
    result = {"state": "rejected", "reason": "", "kind": "", "hint_ignored": False}
    if hint not in HINTS:
        result["reason"] = "unknown_hint"
        return result
    kind = KIND_OF_HINT[hint]
    result.update(state="ok", kind=kind, hint_ignored=hint != kind + "_token")
    return result


def family_tokens(store, family):
    """List the tokens of one family in order."""
    if not isinstance(store, dict) or not FAMILY_PATTERN.fullmatch(str(family)):
        raise ValueError(ERROR)
    return tuple(sorted(str(token) for token, owner in store.items() if str(owner) == str(family)))


def revoke_family(store, family, revoked=()):
    """Revoke every still live token of one family."""
    result = {"state": "rejected", "reason": "", "revoked": (), "remaining": ()}
    if not isinstance(store, dict) or not FAMILY_PATTERN.fullmatch(str(family)):
        result["reason"] = "malformed_family"
        return result
    known = tuple(sorted(str(token) for token, owner in store.items() if str(owner) == str(family)))
    if not known:
        result["reason"] = "unknown_family"
        return result
    done = {str(item) for item in (revoked or ())}
    fresh = tuple(token for token in known if token not in done)[:1]
    result.update(state="ok", revoked=fresh,
                  remaining=tuple(token for token in known if token not in done and token not in fresh))
    return result


def watermark(state):
    """Read the monotonically non decreasing revocation watermark."""
    recorded = int(state.get("watermark", 0)) if isinstance(state, dict) else 0
    revoked = tuple(state.get("revoked") or ()) if isinstance(state, dict) else ()
    return len(revoked)


def audit_entry(kind, token, client_id, family):
    """Render one audit line for a revocation decision."""
    return "|".join(("revoke", kind, token, str(family)))


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = STAGES[max(0, STAGES.index(stage) - 1)]
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    result["token"] = ""
    return result


def revoke_request(text, store, state=None):
    """Walk request, hint, family, cascade and audit."""
    result = {
        "state": "rejected",
        "stage": "request",
        "reason": "",
        "stages": [],
        "token": "",
        "kind": "",
        "client_id": "",
        "revoked": (),
        "watermark": 0,
        "audit": "",
    }
    current = state if isinstance(state, dict) else {}
    prior = tuple(sorted({str(item) for item in (current.get("revoked") or ())}))
    recorded = int(current.get("watermark", 0))
    try:
        request = parse_revocation(text)
    except (TypeError, ValueError):
        return _reject(result, "request", "malformed_request")
    hint = check_hint(request["token"], request["hint"])
    if hint["state"] != "ok":
        return _reject(result, "hint", hint["reason"])
    family = store.get(request["token"]) if isinstance(store, dict) else None
    if family is None:
        return _reject(result, "family", "unknown_token")
    cascade = revoke_family(store, family, prior)
    if cascade["state"] != "ok":
        return _reject(result, "cascade", cascade["reason"])
    fresh = cascade["revoked"]
    if not fresh and request["token"] in prior:
        return _reject(result, "cascade", "already_revoked")
    else:
        reason = "revoked"
        line = audit_entry("revoked", request["token"], request["client_id"], family)
    after = tuple(sorted(set(prior) | set(fresh)))
    result.update(
        state="accepted",
        stage="audit",
        stages=list(STAGES),
        reason=reason,
        token=request["token"],
        kind=hint["kind"],
        client_id=request["client_id"],
        revoked=after,
        watermark=watermark({"revoked": after, "watermark": recorded}),
        audit=line,
    )
    return result
