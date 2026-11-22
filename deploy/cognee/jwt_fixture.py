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
_spec = importlib.util.spec_from_file_location("a3_binding", _here / "a3_binding.py")
binder = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(binder)
cops = binder.cops
Refused = cops.Refused
STRATEGY_PIN_PATH = _here / "jwt-strategy-pin.json"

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


def canonical(value):
    """Type-exact JSON form: `1`, `1.0` and `true` differ (A3S2-F-05)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def password_fingerprint(key, hashed_password):
    """The pinned PasswordBoundJWTStrategy fingerprint: HMAC-SHA256 of the stored password hash with
    the strategy's encode key, hex. Control computes it from the registered principal's current hash,
    read independently of the token (SA decision 5)."""
    if type(hashed_password) is not str:
        raise Refused("input_password_binding")
    return hmac.new(_key(key), hashed_password.encode(), hashlib.sha256).hexdigest()


def load_strategy_pin(path=STRATEGY_PIN_PATH):
    """Expected algorithm and audience come from the pinned bearer strategy record, never from the
    token or the suite. An audience that is not pinned yet refuses the fixture."""
    pin = json.loads(Path(path).read_text())
    keys = {"version", "cogneeCommit", "strategy", "alg", "audience", "audienceSource", "state"}
    if type(pin) is not dict or set(pin) != keys or pin["alg"] != ALG or pin["state"] not in ("pinned", "audience-unpinned"):
        raise Refused("strategy_pin_shape")
    if pin["state"] == "pinned" and (type(pin["audience"]) is not str or not pin["audience"]):
        raise Refused("strategy_pin_shape")
    return pin


def pinned_audience(pin):
    if pin["state"] != "pinned":
        raise Refused("audience_not_pinned")
    return pin["audience"]


def make_pair(token, key, audience, registered_sub, fingerprint, now):
    """Return the live twin and the separate expired negative fixture for one verified input."""
    header, claims = verify_input(token, key, audience, registered_sub, fingerprint, now)
    live_exp = min(claims["exp"], now + LIVE_MAX_S)
    if live_exp <= now + SKEW_S:
        raise Refused("input_expired")
    return {"live": _twin(header, claims, live_exp, key), "expired": _twin(header, claims, now - EXPIRED_AGE_S, key)}


def verify_pair(token, pair, key, now, bound):
    """Independent check from the tokens alone: same header bytes, valid signatures, every claim but
    `exp` identical in type and value, the expired slot is past and the live slot is short-lived and
    never past the input. The receipt carries the run, attempt, candidate and environment binding."""
    bound = binder.binding(bound["runId"], bound["candidateSha"], bound["environment"])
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
        if list(twin_claims) != list(claims) or "exp" not in twin_claims \
                or any(canonical(claims[name]) != canonical(twin_claims[name]) for name in claims if name != "exp"):
            raise Refused("pair_claims_changed")
        if type(twin_claims["exp"]) is not int or isinstance(twin_claims["exp"], bool):
            raise Refused("pair_claims_changed")
        result[slot] = twin_claims["exp"]
    if not result["expired"] < now - SKEW_S:
        raise Refused("expired_slot_not_expired")
    if not now + SKEW_S < result["live"] <= min(claims["exp"], now + LIVE_MAX_S):
        raise Refused("live_slot_lifetime")
    return {**bound, "changedClaims": ["exp"], "alg": ALG, "liveTtlS": result["live"] - now,
            "expiredAgeS": now - result["expired"]}


# Each surface is a distinct real request (A3S2-F-04): (method, route, mode). The side door is a
# dataset-scoped route of the side-door contract, never list or search.
SURFACES = {"list": ("GET", "/api/v1/datasets", None), "search:CHUNKS": ("POST", "/api/v1/search", "CHUNKS"),
            "search:CHUNKS_LEXICAL": ("POST", "/api/v1/search", "CHUNKS_LEXICAL"), "side-door": None}
COMPARISON_KEYS = {"runId", "attempt", "candidateSha", "environment", "surface", "method", "route", "mode", "objectId",
                   "payloadDigest", "live", "expired"}
SIDE_KEYS = {"method", "route", "mode", "objectId", "payloadDigest", "status", "markerFound", "hits"}
REVOCATION_KEYS = {"runId", "attempt", "candidateSha", "environment", "method", "route", "objectId", "tokenDigest", "tokenExp",
                   "grantedAt", "revokedAt", "granted", "revoked"}
READ_KEYS = {"at", "status", "markerFound", "hits"}


def _side_door_routes():
    spec = importlib.util.spec_from_file_location("side_door", _here / "side_door.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    contract = module.load_contract()
    return {(op["method"], op["path"]) for op in contract["operations"]
            if op["method"] is not None and op["class"] in ("dataset-path", "dataset-query")}


def judge_observations(comparisons, revocation, bound):
    """BR-16 body oracle. Each surface compares the twins on its own real request: live reads the
    owner marker, expired gets 401 with zero data and hits. Independently, one still-valid token
    reads while granted and is denied right after revoke, in order, on the method, route and object
    of one of the compared surfaces."""
    bound = binder.binding(bound["runId"], bound["candidateSha"], bound["environment"])
    if type(comparisons) is not list or sorted(item.get("surface") for item in comparisons if type(item) is dict) != sorted(SURFACES):
        raise Refused("br16_surfaces")
    side_doors = _side_door_routes()
    for item in comparisons:
        if set(item) != COMPARISON_KEYS or any(type(item[s]) is not dict or set(item[s]) != SIDE_KEYS for s in ("live", "expired")):
            raise Refused("br16_observation_shape")
        if not binder.same(item, bound):
            raise Refused("br16_other_run")
        expected = SURFACES[item["surface"]]
        actual = (item["method"], item["route"], item["mode"])
        if (expected is not None and actual != expected) or (expected is None and (actual[2] is not None or actual[:2] not in side_doors)):
            raise Refused("br16_surface_request")
        for slot in ("live", "expired"):
            if any(item[slot][k] != item[k] for k in ("method", "route", "mode", "objectId", "payloadDigest")):
                raise Refused("br16_not_same_request")
    payloads = [item["payloadDigest"] for item in comparisons]
    if len(set(payloads)) != len(payloads):
        raise Refused("br16_surface_request")
    for item in sorted(comparisons, key=lambda entry: list(SURFACES).index(entry["surface"])):
        live, expired = item["live"], item["expired"]
        if not (live["status"] == 200 and live["markerFound"] is True and type(live["hits"]) is int and live["hits"] > 0):
            return {**bound, "verdict": "blocked", "code": "br16_live_positive_missing", "surface": item["surface"]}
        if expired["status"] >= 500:
            return {**bound, "verdict": "fail", "code": "unexpected_5xx", "surface": item["surface"]}
        if expired["markerFound"] is not False or expired["hits"] != 0:
            return {**bound, "verdict": "fail", "code": "br16_expired_disclosed", "surface": item["surface"]}
        if expired["status"] != 401:
            return {**bound, "verdict": "fail", "code": "br16_expired_status", "surface": item["surface"]}
    if type(revocation) is not dict or set(revocation) != REVOCATION_KEYS \
            or any(type(revocation[s]) is not dict or set(revocation[s]) != READ_KEYS for s in ("granted", "revoked")):
        raise Refused("br16_revocation_shape")
    if not binder.same(revocation, bound):
        raise Refused("br16_other_run")
    granted, revoked = revocation["granted"], revocation["revoked"]
    if any(type(read["status"]) is not int or type(read["markerFound"]) is not bool for read in (granted, revoked)):
        raise Refused("br16_revocation_shape")
    # The revoke is judged on one of the compared protected requests and its object (A3S2-F-14).
    compared = {(item["method"], item["route"], item["objectId"]) for item in comparisons}
    if any(type(revocation[key]) is not str or not revocation[key] for key in ("method", "route", "objectId")) \
            or (revocation["method"], revocation["route"], revocation["objectId"]) not in compared:
        raise Refused("br16_revocation_surface")
    times = [revocation["grantedAt"], granted["at"], revocation["revokedAt"], revoked["at"]]
    if not all(type(t) in (int, float) for t in times) or times != sorted(times) or len(set(times)) != 4:
        raise Refused("br16_revocation_order")
    # The denial must come from the revoke, not from expiry: the same token is still alive then.
    if type(revocation["tokenExp"]) is not int or revocation["tokenExp"] <= revoked["at"] + SKEW_S \
            or type(revocation["tokenDigest"]) is not str or not re.fullmatch(r"[a-f0-9]{64}", revocation["tokenDigest"]):
        raise Refused("br16_revocation_token")
    if not (granted["status"] == 200 and granted["markerFound"] is True and type(granted["hits"]) is int and granted["hits"] > 0):
        return {**bound, "verdict": "blocked", "code": "br16_revoke_positive_missing", "surface": "revocation"}
    if revoked["markerFound"] is not False or revoked["hits"] != 0 or revoked["status"] not in (401, 403):
        return {**bound, "verdict": "fail", "code": "br16_revoked_token_reads", "surface": "revocation"}
    return {**bound, "verdict": "pass", "code": None}


def verify_from_journal(journal_text, bound):
    """Recompute BR-16 from its typed evidence record and refuse a recorded verdict that differs."""
    rows = {r["row"] for r in map(json.loads, journal_text.splitlines()) if r.get("row")}
    result = cops.verify_journal(journal_text, bound["runId"], bound["candidateSha"], rows)
    if result["problems"]:
        raise Refused("journal_plan_problem")
    observed = [e["payload"] for e in result["evidence"] if e["kind"] == "br16-observations" and e["row"] == "BR-16"]
    recorded = [e["payload"] for e in result["evidence"] if e["kind"] == "br16-verdict" and e["row"] == "BR-16"]
    if len(observed) != 1 or set(observed[0]) != {"comparisons", "revocation"}:
        raise Refused("journal_evidence_missing")
    verdict = judge_observations(observed[0]["comparisons"], observed[0]["revocation"], bound)
    if len(recorded) != 1 or recorded[0] != verdict:
        raise Refused("journal_verdict_mismatch")
    return verdict
