"""Route matrix for routes.py (#576 B1 decision 1). Stdlib only: `python3 -I -B routes_test.py` on the host, and the
image build runs it after the patch. Prints one line per case so a CI log shows the matrix that was checked."""

from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import routes as r  # noqa: E402

RECEIVER = b"receiver-leaf-der"
RECEIVER_2 = b"second-receiver-leaf-der"
BROKER = b"broker-leaf-der"
OTHER = b"same-ca-unpinned-leaf-der"
PEERS = r.Peers.parse(",".join(r.peer_digest(der) for der in (RECEIVER, RECEIVER_2)), r.peer_digest(BROKER))

# (label, method, path, peer, body length, bearer, expected route or status)
CASES = [
    ("anonymous openapi", "GET", r.OPENAPI_PATH, None, 0, False, r.OPENAPI),
    ("broker openapi", "GET", r.OPENAPI_PATH, BROKER, 0, False, r.OPENAPI),
    ("openapi with body", "GET", r.OPENAPI_PATH, None, 1, False, 403),
    ("receiver search", "POST", r.SEARCH_PATH, RECEIVER, 120, True, r.SEARCH),
    ("second receiver search", "POST", r.SEARCH_PATH, RECEIVER_2, 120, True, r.SEARCH),
    ("anonymous search", "POST", r.SEARCH_PATH, None, 120, True, 403),
    ("broker search", "POST", r.SEARCH_PATH, BROKER, 120, True, 403),
    ("unpinned same-CA search", "POST", r.SEARCH_PATH, OTHER, 120, True, 403),
    ("receiver GET search", "GET", r.SEARCH_PATH, RECEIVER, 0, True, 403),
    ("broker login", "POST", r.LOGIN_PATH, BROKER, 80, False, r.LOGIN),
    ("anonymous login", "POST", r.LOGIN_PATH, None, 80, False, 403),
    ("receiver login", "POST", r.LOGIN_PATH, RECEIVER, 80, False, 403),
    ("unpinned same-CA login", "POST", r.LOGIN_PATH, OTHER, 80, False, 403),
    ("broker login with bearer", "POST", r.LOGIN_PATH, BROKER, 80, True, 403),
    ("broker GET login", "GET", r.LOGIN_PATH, BROKER, 0, False, 403),
    ("broker empty login", "POST", r.LOGIN_PATH, BROKER, 0, False, 400),
    ("broker oversized login", "POST", r.LOGIN_PATH, BROKER, r.MAX_LOGIN_BODY + 1, False, 413),
    ("broker login at cap", "POST", r.LOGIN_PATH, BROKER, r.MAX_LOGIN_BODY, False, r.LOGIN),
    ("broker self", "GET", r.SELF_PATH, BROKER, 0, True, r.SELF),
    ("anonymous self", "GET", r.SELF_PATH, None, 0, True, 403),
    ("receiver self", "GET", r.SELF_PATH, RECEIVER, 0, True, 403),
    ("broker self without bearer", "GET", r.SELF_PATH, BROKER, 0, False, 403),
    ("broker self with body", "GET", r.SELF_PATH, BROKER, 3, True, 400),
    ("broker POST self", "POST", r.SELF_PATH, BROKER, 0, True, 403),
    ("broker register", "POST", "/api/v1/auth/register", BROKER, 80, False, 404),
    ("broker add", "POST", "/api/v1/add", BROKER, 80, True, 404),
    ("receiver datasets", "GET", "/api/v1/datasets", RECEIVER, 0, True, 404),
    ("anonymous root", "GET", "/", None, 0, False, 404),
]


def main() -> int:
    for label, method, path, peer, length, bearer, expected in CASES:
        try:
            got: object = r.classify(method, path, peer, length, bearer, PEERS)
        except r.RouteDenied as denied:
            got = denied.status
        assert got == expected, f"{label}: expected {expected}, got {got}"
        print(f"F05 routes: {label} -> {got}")
    for receivers, brokers in (("", PEERS.brokers), ("x" * 64, ""), (r.peer_digest(BROKER), r.peer_digest(BROKER)),
                               ("A" * 64, "b" * 64), ("a" * 64, "b" * 64 + "," + "b" * 64)):
        try:
            r.Peers.parse(receivers if isinstance(receivers, str) else ",".join(receivers),
                          brokers if isinstance(brokers, str) else ",".join(brokers))
        except ValueError:
            continue
        raise AssertionError(f"accepted invalid peer sets {receivers!r} / {brokers!r}")
    print(f"F05 routes: ok ({len(CASES)} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
