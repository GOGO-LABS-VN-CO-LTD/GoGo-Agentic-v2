"""Route policy of the F-05 gate listener (#576 B1, oracle design decision 1). Stdlib only, so the host runs
routes_test.py without the image's dependencies; the image build runs it too.

One origin keeps the providerInstance/endpointId/origin/image binding, so the native-auth routes share the gate
listener with search. TLS on that listener accepts both the receiver CA and the broker CA, which alone would let a
broker certificate reach search or a receiver certificate reach login. Authorization therefore never rests on the
CA: it is the SHA-256 of the exact leaf the connection presented, against two disjoint pinned sets, per route.

| route                       | caller                          | extra                                        |
|-----------------------------|---------------------------------|----------------------------------------------|
| GET  /openapi.json          | anyone (no admission)           | no body                                      |
| POST /api/v1/search         | pinned receiver leaf            | admission token (checked by the gate)        |
| POST /api/v1/auth/login     | pinned broker leaf              | form body <= MAX_LOGIN_BODY, no bearer        |
| GET  /api/v1/users/me       | pinned broker leaf              | bearer, no body                              |

Everything else is 404, and a known path with the wrong method or caller is 403. Registration, ingestion and
administration stay on the admin listener (separate CA).
"""

from __future__ import annotations

import dataclasses
import hashlib
import re

OPENAPI_PATH = "/openapi.json"
SEARCH_PATH = "/api/v1/search"
LOGIN_PATH = "/api/v1/auth/login"
SELF_PATH = "/api/v1/users/me"
OPENAPI, SEARCH, LOGIN, SELF = "openapi", "search", "login", "self"
MAX_LOGIN_BODY = 4096
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


class RouteDenied(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


@dataclasses.dataclass(frozen=True)
class Peers:
    receivers: frozenset[str]
    brokers: frozenset[str]

    @staticmethod
    def parse(receivers: str, brokers: str) -> "Peers":
        """Comma-separated lowercase SHA-256 of each pinned leaf (DER). Both sets non-empty and disjoint."""
        parsed = []
        for text in (receivers, brokers):
            values = [value for value in text.split(",") if value]
            if not values or any(not _DIGEST.match(value) for value in values) or len(set(values)) != len(values):
                raise ValueError("F05 gate: invalid pinned peer set")
            parsed.append(frozenset(values))
        if parsed[0] & parsed[1]:
            raise ValueError("F05 gate: a leaf cannot be both receiver and broker")
        return Peers(parsed[0], parsed[1])


def peer_digest(peer_der: bytes | None) -> str | None:
    return hashlib.sha256(peer_der).hexdigest() if peer_der else None


def classify(method: str, path: str, peer_der: bytes | None, body_length: int, has_bearer: bool, peers: Peers) -> str:
    """The route a request may take, or RouteDenied. Decided before any byte reaches Cognee."""
    peer = peer_digest(peer_der)
    if path == OPENAPI_PATH:
        if method != "GET" or body_length:
            raise RouteDenied(403)
        return OPENAPI
    if path == SEARCH_PATH:
        if peer is None or peer not in peers.receivers or method != "POST":
            raise RouteDenied(403)
        return SEARCH
    if path == LOGIN_PATH:
        if peer is None or peer not in peers.brokers or method != "POST" or has_bearer:
            raise RouteDenied(403)
        if body_length == 0 or body_length > MAX_LOGIN_BODY:
            raise RouteDenied(413 if body_length else 400)
        return LOGIN
    if path == SELF_PATH:
        if peer is None or peer not in peers.brokers or method != "GET" or not has_bearer:
            raise RouteDenied(403)
        if body_length:
            raise RouteDenied(400)
        return SELF
    raise RouteDenied(404)
