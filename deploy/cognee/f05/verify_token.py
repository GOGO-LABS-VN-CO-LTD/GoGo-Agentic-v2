"""GoGo F-05 admission token verifier (#576 B1, ADR 0006 option a).

Mirrors src/brain/receiver-token.ts. The gate verifies the token again from the bytes it actually received and the
peer certificate the TLS stack presented; nothing in a header is trusted on its own. Digest helpers are stdlib; only
the Ed25519 check needs `cryptography`, which the pinned Cognee image ships (pyproject core dependency).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re

TOKEN_TYPE = "gogo-brain-admission+jwt"
ALGORITHM = "EdDSA"
MAX_LIFETIME_MS = 300_000
MAX_TOKEN_BYTES = 8_192
SCOPE_VERSION = "gogo.brain.admission-scope.v1"

_B64 = re.compile(r"^[A-Za-z0-9_-]+$")
_JTI = re.compile(r"^[A-Za-z0-9_-]{43}$")
_SIG = re.compile(r"^[A-Za-z0-9_-]{86}$")
_HEX = re.compile(r"^[0-9a-f]{64}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")
_MAX_SAFE = 9_007_199_254_740_991

_HEADER_KEYS = {"alg", "typ", "kid"}
_CLAIM_KEYS = {"iss", "aud", "jti", "iat", "exp", "rsv", "dsp", "rqd", "cnf", "scd", "ddl", "scp"}
_SCOPE_KEYS = {
    "environmentId", "callerScopeId", "brainScopeId", "brainId", "datasetId", "action", "actorId", "principalId",
    "role", "scopeEpoch", "grantId", "grantRevision", "grantEpoch", "credentialEpoch", "registryIncarnation",
    "searchMode", "topK",
}


class Denied(Exception):
    """Any verification failure. The gate answers it with a bare 403 and never says which check failed."""


def sha256_hex(data: bytes | str) -> str:
    return hashlib.sha256(data.encode("utf-8") if isinstance(data, str) else data).hexdigest()


def _counter(value: object, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum or value > _MAX_SAFE:
        raise Denied()
    return value


def _text(value: object, maximum: int, pattern: re.Pattern[str] | None = None) -> str:
    if type(value) is not str or not 1 <= len(value) <= maximum or (pattern and not pattern.match(value)):
        raise Denied()
    return value


def _strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Denied()
        result[key] = value
    return result


def _json(part: str) -> dict[str, object]:
    if not _B64.match(part):
        raise Denied()
    try:
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        value = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_strict_object)
    except (ValueError, UnicodeDecodeError) as error:
        raise Denied() from error
    if not isinstance(value, dict):
        raise Denied()
    # Canonical base64url only: re-encoding must give the same text.
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != part:
        raise Denied()
    return value


def parse_scope(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != _SCOPE_KEYS:
        raise Denied()
    _text(value["environmentId"], 128, _ID)
    _text(value["callerScopeId"], 256)
    _text(value["brainScopeId"], 256)
    _text(value["brainId"], 128, _ID)
    _text(value["datasetId"], 36, _UUID)
    if value["action"] != "search" or value["role"] not in ("specialist", "external_agent", "service"):
        raise Denied()
    for key in ("actorId", "principalId", "grantId"):
        _text(value[key], 128, _ID)
    for key in ("scopeEpoch", "grantRevision", "grantEpoch", "credentialEpoch"):
        _counter(value[key])
    _counter(value["registryIncarnation"], 1)
    if value["searchMode"] not in ("CHUNKS", "CHUNKS_LEXICAL"):
        raise Denied()
    top_k = _counter(value["topK"], 1)
    if top_k > 64:
        raise Denied()
    return value


def scope_digest(scope: dict[str, object]) -> str:
    """Same field order as admissionScopeDigest (TS) and v2.brain_admission_scope_digest (0111)."""
    s = parse_scope(scope)
    fields = [
        SCOPE_VERSION, s["environmentId"], s["callerScopeId"], s["brainScopeId"], s["brainId"], s["datasetId"],
        s["action"], s["actorId"], s["principalId"], s["role"], str(s["scopeEpoch"]), s["grantId"],
        str(s["grantRevision"]), str(s["grantEpoch"]), str(s["credentialEpoch"]), str(s["registryIncarnation"]),
        s["searchMode"], str(s["topK"]),
    ]
    return sha256_hex("\n".join(str(field) for field in fields))


def jti_digest(jti: str) -> str:
    return sha256_hex(_text(jti, 43, _JTI))


def decode(token: str) -> tuple[str, str, str, dict[str, object], dict[str, object]]:
    """Structural decode without any trust decision. Returns header/payload text, signature, header and claims."""
    if type(token) is not str or len(token) > MAX_TOKEN_BYTES:
        raise Denied()
    parts = token.split(".")
    if len(parts) != 3:
        raise Denied()
    header_text, payload_text, signature = parts
    header = _json(header_text)
    if set(header) != _HEADER_KEYS or header["alg"] != ALGORITHM or header["typ"] != TOKEN_TYPE:
        raise Denied()
    _text(header["kid"], 128)
    if not _SIG.match(signature):
        raise Denied()
    claims = _json(payload_text)
    if set(claims) != _CLAIM_KEYS:
        raise Denied()
    _text(claims["iss"], 512)
    _text(claims["aud"], 512)
    _text(claims["jti"], 43, _JTI)
    for key in ("iat", "exp", "ddl"):
        _counter(claims[key])
    for key in ("rsv", "dsp"):
        _text(claims[key], 36, _UUID)
    for key in ("rqd", "cnf", "scd"):
        _text(claims[key], 64, _HEX)
    parse_scope(claims["scp"])
    return header_text, payload_text, signature, header, claims


def check_claims(claims: dict[str, object], *, issuer: str, audience: str, request_bytes: bytes,
                 peer_digest: str, now_ms: int) -> None:
    """Everything except the signature. Equality at expiry is expired, as in the TS verifier."""
    exp_ms = _counter(claims["exp"]) * 1_000
    ddl = _counter(claims["ddl"])
    iat_ms = _counter(claims["iat"]) * 1_000
    if (claims["iss"] != issuer or claims["aud"] != audience or not now_ms < exp_ms or exp_ms > ddl
            or ddl - iat_ms > MAX_LIFETIME_MS + 1_000 or claims["scd"] != scope_digest(claims["scp"])
            or claims["cnf"] != peer_digest or claims["rqd"] != sha256_hex(request_bytes)):
        raise Denied()


def verify(token: str, *, public_key, kid: str, issuer: str, audience: str, request_bytes: bytes,
           peer_der: bytes, now_ms: int) -> dict[str, object]:
    """Full verification. `public_key` is a cryptography Ed25519PublicKey pinned by configuration."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        header_text, payload_text, signature, header, claims = decode(token)
        if header["kid"] != kid or not isinstance(public_key, Ed25519PublicKey) or not peer_der:
            raise Denied()
        try:
            public_key.verify(base64.urlsafe_b64decode(signature + "=="),
                              ".".join([header_text, payload_text]).encode("ascii"))
        except InvalidSignature as error:
            raise Denied() from error
        check_claims(claims, issuer=issuer, audience=audience, request_bytes=request_bytes,
                     peer_digest=sha256_hex(peer_der), now_ms=now_ms)
        return claims
    except Denied:
        raise
    except Exception as error:  # Any parser or library surprise is a denial, never a pass.
        raise Denied() from error
