"""A3 S2 BR-16 expired/live twin fixture (design §5.1, Owner D-3). Dormant under the legacy contract.

Owner D-3 (2026-11-21): only the `exp` claim may change; the signature is recomputed with the
test key; subject, tenant, scope, grants and every other claim stay as issued; the expired-token
negative fixture is kept separate; the production key is never used.

The key is the per-run 64-hex secret control generates for the run's Cognee container (the driver
and Gate 0 already do this; it is used as its UTF-8 bytes, like the pinned strategy). Control
verifies the live input of a disposable principal it registered before making a pair, and refuses
expired, foreign, wrong-audience or unbound input before any token exists. `verify_pair` re-checks
a pair independently from the three tokens. Tokens never reach an ack, the journal or an artifact:
they live only in the protected fixture scratch (`fixture_scratch.py`).
"""

import base64
import hashlib
import hmac
import importlib.util
import json
import re
from pathlib import Path

_here = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("cops", _here / "cops.py")
cops = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cops)
Refused = cops.Refused

ALG = "HS256"
LIVE_MAX_S = 30
EXPIRED_AGE_S = 3600
SKEW_S = 2
# Claims the pinned strategy writes and reads (PasswordBoundJWTStrategy: sub, aud, pwd; exp from
# the JWT lifetime). The set is not closed: any further claim is copied unchanged.
REQUIRED_CLAIMS = ("sub", "aud", "pwd", "exp")
PER_RUN_KEY = re.compile(r"[a-f0-9]{64}")


def _b64decode(segment):
    if type(segment) is not str or not re.fullmatch(r"[A-Za-z0-9_-]+", segment):
        raise ValueError("segment")
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _b64encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _key(key):
    if type(key) is not str or not PER_RUN_KEY.fullmatch(key):
        raise Refused("key_not_per_run_test_key")
    return key.encode()


def _sign(header, payload, key):
    return _b64encode(hmac.new(_key(key), f"{header}.{payload}".encode(), hashlib.sha256).digest())


def _parse(token, key):
    """Split, check the pinned algorithm and the signature, and decode the claims."""
    if type(token) is not str or token.count(".") != 2:
        raise Refused("token_shape")
    header, payload, signature = token.split(".")
    try:
        head = json.loads(_b64decode(header))
        claims = json.loads(_b64decode(payload))
    except (ValueError, UnicodeDecodeError):
        raise Refused("token_shape") from None
    if type(head) is not dict or head.get("alg") != ALG or type(claims) is not dict:
        raise Refused("token_algorithm")
    if not hmac.compare_digest(_sign(header, payload, key), signature):
        raise Refused("token_signature")
    return header, claims


def _audience_ok(claim, audience):
    return claim == audience or (type(claim) is list and audience in claim)


def verify_input(token, key, audience, registered_sub, fingerprint, now):
    """Accept only the live token of the disposable principal control registered for this run/row.
    `fingerprint(sub)` is control's port to the current password fingerprint for that principal."""
    header, claims = _parse(token, key)
    if any(name not in claims for name in REQUIRED_CLAIMS):
        raise Refused("input_claims_missing")
    if type(claims["exp"]) is not int or isinstance(claims["exp"], bool):
        raise Refused("input_claims_missing")
    if claims["sub"] != registered_sub:
        raise Refused("input_wrong_principal")
    if not _audience_ok(claims["aud"], audience):
        raise Refused("input_wrong_audience")
    if claims["exp"] <= now + SKEW_S:
        raise Refused("input_expired")
    expected = fingerprint(registered_sub)
    if type(claims["pwd"]) is not str or type(expected) is not str or not hmac.compare_digest(claims["pwd"], expected):
        raise Refused("input_password_binding")
    return header, claims


def _twin(header, claims, exp, key):
    # Every claim is copied in its issued order; only `exp` takes a new value.
    payload = _b64encode(json.dumps({name: (exp if name == "exp" else value) for name, value in claims.items()},
                                    separators=(",", ":")).encode())
    return f"{header}.{payload}.{_sign(header, payload, key)}"


def make_pair(token, key, audience, registered_sub, fingerprint, now):
    """Return the live twin and the separate expired negative fixture for one verified input."""
    header, claims = verify_input(token, key, audience, registered_sub, fingerprint, now)
    live_exp = min(claims["exp"], now + LIVE_MAX_S)
    if live_exp <= now + SKEW_S:
        raise Refused("input_expired")
    return {"live": _twin(header, claims, live_exp, key), "expired": _twin(header, claims, now - EXPIRED_AGE_S, key)}


def check_binding(run_id, candidate_sha):
    if type(run_id) is not str or type(candidate_sha) is not str or not re.fullmatch(r"brain-real-\d+-\d+", run_id) \
            or not re.fullmatch(r"[a-f0-9]{40}", candidate_sha):
        raise Refused("invalid_run_binding")
    return {"runId": run_id, "candidateSha": candidate_sha}


def verify_pair(token, pair, key, now, run_id, candidate_sha):
    """Independent check from the tokens alone: same header bytes, valid signatures, the changed
    claim set is exactly {exp}, the expired slot is past and the live slot is short-lived. The
    receipt names the run and candidate it was made for."""
    bound = check_binding(run_id, candidate_sha)
    if type(pair) is not dict or set(pair) != {"live", "expired"}:
        raise Refused("pair_shape")
    header, claims = _parse(token, key)
    result = {}
    for slot in ("live", "expired"):
        try:
            twin_header, twin_claims = _parse(pair[slot], key)
        except Refused as error:
            raise Refused("pair_signature" if error.code == "token_signature" else error.code) from None
        if twin_header != header:
            raise Refused("pair_header_changed")
        changed = sorted(name for name in set(claims) | set(twin_claims)
                         if name not in claims or name not in twin_claims or claims[name] != twin_claims[name])
        if changed != ["exp"]:
            raise Refused("pair_claims_changed")
        result[slot] = twin_claims["exp"]
    if not result["expired"] < now - SKEW_S:
        raise Refused("expired_slot_not_expired")
    if not now + SKEW_S < result["live"] <= min(claims["exp"], now + LIVE_MAX_S):
        raise Refused("live_slot_lifetime")
    return {**bound, "changedClaims": ["exp"], "alg": ALG, "liveTtlS": result["live"] - now, "expiredAgeS": now - result["expired"]}


SURFACES = ("list", "search:CHUNKS", "search:CHUNKS_LEXICAL", "side-door")
COMPARISON_KEYS = {"runId", "candidateSha", "surface", "method", "route", "objectId", "payloadDigest", "live", "expired"}
SIDE_KEYS = {"method", "route", "objectId", "payloadDigest", "status", "markerFound", "hits"}


def judge_observations(comparisons, revocation, run_id, candidate_sha):
    """BR-16 body oracle. Each surface compares the twins on the same route, method, object and
    payload: live reads the owner marker, expired gets 401 with zero data and hits. Independently,
    a pre-revocation token reads while granted and is denied right after revoke on the same object.
    Every observation must come from this run on this candidate; the verdict names both."""
    bound = check_binding(run_id, candidate_sha)
    if type(comparisons) is not list or sorted(item.get("surface") for item in comparisons if type(item) is dict) != sorted(SURFACES):
        raise Refused("br16_surfaces")
    for item in comparisons:
        if set(item) != COMPARISON_KEYS or any(type(item[s]) is not dict or set(item[s]) != SIDE_KEYS for s in ("live", "expired")):
            raise Refused("br16_observation_shape")
        if item["runId"] != run_id or item["candidateSha"] != candidate_sha:
            raise Refused("br16_other_run")
        for slot in ("live", "expired"):
            if any(item[slot][k] != item[k] for k in ("method", "route", "objectId", "payloadDigest")):
                raise Refused("br16_not_same_request")
        live, expired = item["live"], item["expired"]
        if not (live["status"] == 200 and live["markerFound"] is True and type(live["hits"]) is int and live["hits"] > 0):
            return {**bound, "verdict": "blocked", "code": "br16_live_positive_missing", "surface": item["surface"]}
        if expired["status"] >= 500:
            return {**bound, "verdict": "fail", "code": "unexpected_5xx", "surface": item["surface"]}
        if expired["markerFound"] is not False or expired["hits"] != 0:
            return {**bound, "verdict": "fail", "code": "br16_expired_disclosed", "surface": item["surface"]}
        if expired["status"] != 401:
            return {**bound, "verdict": "fail", "code": "br16_expired_status", "surface": item["surface"]}
    keys = {"runId", "candidateSha", "objectId", "granted", "revoked"}
    if type(revocation) is not dict or set(revocation) != keys:
        raise Refused("br16_revocation_shape")
    if revocation["runId"] != run_id or revocation["candidateSha"] != candidate_sha:
        raise Refused("br16_other_run")
    granted, revoked = revocation["granted"], revocation["revoked"]
    if any(type(side) is not dict or side.get("objectId") != revocation["objectId"] for side in (granted, revoked)):
        raise Refused("br16_not_same_request")
    if not (granted.get("status") == 200 and granted.get("markerFound") is True):
        return {**bound, "verdict": "blocked", "code": "br16_revoke_positive_missing", "surface": "revocation"}
    if revoked.get("markerFound") is not False or revoked.get("status") not in (401, 403):
        return {**bound, "verdict": "fail", "code": "br16_revoked_token_reads", "surface": "revocation"}
    return {**bound, "verdict": "pass", "code": None}
