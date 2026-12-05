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
TOKEN_PATTERN = re.compile(r"(rt|at)_[0-9a-f]{20,32}")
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
    # The charset is part of the wire format: never normalize the case of a
    # token, otherwise an uppercase token would be silently accepted.
    token = _text(fields["token"], 40)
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
    # The token prefix decides the kind; the hint never does.
    kind = "refresh" if str(token).startswith("rt_") else "access"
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
    # Whole-family cascade: every member not already revoked is revoked now.
    fresh = tuple(token for token in known if token not in done)
    result.update(state="ok", revoked=fresh, remaining=())
    return result


def watermark(state):
    """Read the monotonically non decreasing revocation watermark."""
    if not isinstance(state, dict):
        return 0
    revoked = tuple(state.get("revoked") or ())
    try:
        recorded = int(state.get("watermark", 0))
    except (TypeError, ValueError):
        recorded = 0
    # The watermark is the larger of the recorded value and the revoked count,
    # so it can only ever move upwards.
    return max(recorded, len(revoked))


def audit_entry(kind, token, client_id, family):
    """Render one audit line for a revocation decision."""
    # Action, result, token, client and family -- all five, in that order.
    return "|".join(("revoke", kind, token, str(client_id), str(family)))


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    idx = STAGES.index(stage)
    # The walk stops at the refusing stage, which counts as walked.
    result["stages"] = list(STAGES[: idx + 1])
    # A refusal yields no token, kind, client, revoked set or audit line.
    result["token"] = ""
    result["kind"] = ""
    result["client_id"] = ""
    result["revoked"] = ()
    result["watermark"] = 0
    result["audit"] = ""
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
    try:
        recorded = int(current.get("watermark", 0))
    except (TypeError, ValueError):
        recorded = 0

    # Stage 1: request.
    try:
        request = parse_revocation(text)
    except (TypeError, ValueError):
        return _reject(result, "request", "malformed_request")

    # Stage 2: hint.  An unrecognizable hint value is a format error; a merely
    # wrong hint is ignored because the token prefix decides the kind.
    hint = check_hint(request["token"], request["hint"])
    if hint["state"] != "ok":
        return _reject(result, "hint", hint["reason"])

    # Stage 3: family lookup.
    family = store.get(request["token"]) if isinstance(store, dict) else None
    if family is None:
        # An unknown token still answers successfully: the response must not
        # reveal whether the token exists.  Nothing is written to the revoked
        # set and the watermark does not move.
        result.update(
            state="accepted",
            stage="audit",
            stages=list(STAGES),
            reason="unknown_token",
            token=request["token"],
            kind=hint["kind"],
            client_id=request["client_id"],
            revoked=prior,
            watermark=max(recorded, len(prior)),
            audit=audit_entry("unknown", request["token"], request["client_id"], "none"),
        )
        return result

    # Stage 4: whole-family cascade.
    cascade = revoke_family(store, family, prior)
    if cascade["state"] != "ok":
        return _reject(result, "cascade", cascade["reason"])
    fresh = cascade["revoked"]

    if fresh:
        reason = "revoked"
        audit_kind = "revoked"
        # Union with the existing set, kept in byte order.
        after = tuple(sorted(set(prior) | set(fresh)))
    else:
        # Replaying a request for a token whose family is already revoked must
        # succeed without moving the set or the watermark.
        reason = "already_revoked"
        audit_kind = "already"
        after = prior

    # Stage 5: audit.
    result.update(
        state="accepted",
        stage="audit",
        stages=list(STAGES),
        reason=reason,
        token=request["token"],
        kind=hint["kind"],
        client_id=request["client_id"],
        revoked=after,
        watermark=max(recorded, len(after)),
        audit=audit_entry(audit_kind, request["token"], request["client_id"], family),
    )
    return result
