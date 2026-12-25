"""Golden-vector test for verify_token.py. The image build runs it in full (`python -I`); the vector is shared with
test/brain/receiver-token.test.ts, so a drift between the TS minter and this verifier fails one of the two.

`--digests-only` runs only the stdlib part (no `cryptography`) for hosts without the image's dependencies.
"""

from __future__ import annotations

import base64
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import verify_token as vt  # noqa: E402

VECTORS = json.loads((pathlib.Path(__file__).resolve().parent / "token-vectors.json").read_text())


def digests() -> int:
    _h, _p, _s, _header, claims = vt.decode(VECTORS["token"])
    expected = VECTORS["expected"]
    request = base64.b64decode(VECTORS["requestBase64"])
    peer = base64.b64decode(VECTORS["peerDerBase64"])
    assert vt.scope_digest(claims["scp"]) == expected["scopeDigest"] == claims["scd"]
    assert vt.jti_digest(claims["jti"]) == expected["jtiDigest"]
    assert vt.sha256_hex(request) == expected["requestDigest"] == claims["rqd"]
    assert vt.sha256_hex(peer) == expected["peerDigest"] == claims["cnf"]
    base = dict(issuer=VECTORS["issuer"], audience=VECTORS["audience"], request_bytes=request,
                peer_digest=vt.sha256_hex(peer))
    vt.check_claims(claims, now_ms=VECTORS["verifyAtMs"], **base)
    refusals = [
        dict(base, now_ms=VECTORS["expiredAtMs"]),
        dict(base, now_ms=VECTORS["verifyAtMs"], audience="urn:other"),
        dict(base, now_ms=VECTORS["verifyAtMs"], issuer="urn:other"),
        dict(base, now_ms=VECTORS["verifyAtMs"], request_bytes=request + b" "),
        dict(base, now_ms=VECTORS["verifyAtMs"], peer_digest="0" * 64),
    ]
    for case in refusals:
        try:
            vt.check_claims(claims, **case)
        except vt.Denied:
            continue
        raise AssertionError("accepted a refused binding")
    tampered = dict(claims, scp=dict(claims["scp"], topK=claims["scp"]["topK"] + 1))
    try:
        vt.check_claims(tampered, now_ms=VECTORS["verifyAtMs"], **base)
    except vt.Denied:
        pass
    else:
        raise AssertionError("accepted a scope that does not match scd")
    return 7


def signatures() -> int:
    from cryptography.hazmat.primitives.serialization import load_der_public_key

    key = load_der_public_key(base64.b64decode(VECTORS["publicKeySpkiBase64"]))
    request = base64.b64decode(VECTORS["requestBase64"])
    peer = base64.b64decode(VECTORS["peerDerBase64"])
    common = dict(public_key=key, kid=VECTORS["kid"], issuer=VECTORS["issuer"], audience=VECTORS["audience"],
                  request_bytes=request, peer_der=peer, now_ms=VECTORS["verifyAtMs"])
    claims = vt.verify(VECTORS["token"], **common)
    assert claims["dsp"] == "9b1a8d0e-4b8f-4d2a-8e0c-6a5f1d2e3c4b"
    header, payload, signature = VECTORS["token"].split(".")
    flipped = bytearray(base64.urlsafe_b64decode(signature + "=="))
    flipped[0] ^= 1
    forged = ".".join([header, payload, base64.urlsafe_b64encode(bytes(flipped)).rstrip(b"=").decode()])
    for token, overrides in [(forged, {}), (VECTORS["token"], {"kid": "other"}), (VECTORS["token"], {"peer_der": b""})]:
        try:
            vt.verify(token, **dict(common, **overrides))
        except vt.Denied:
            continue
        raise AssertionError("accepted a forged or unpinned token")
    return 4


if __name__ == "__main__":
    count = digests()
    if "--digests-only" not in sys.argv[1:]:
        count += signatures()
    print(f"verify_token vectors: {count} checks passed")
