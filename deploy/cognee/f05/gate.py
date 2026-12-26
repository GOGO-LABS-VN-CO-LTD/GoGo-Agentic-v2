"""GoGo F-05 backend gate (#576 B1, ADR 0006 option a). Runs inside the derived Cognee image as the only server.

Two listeners share one process, one event loop and one Cognee app (wrapped by recorder.wrap):

* gate listener (TLS 1.3, client certificate optional, receiver CA and broker CA): `GET /openapi.json` without
  admission; `POST /api/v1/search` only from a pinned receiver leaf with a valid admission token; and the two native
  auth routes `POST /api/v1/auth/login` and `GET /api/v1/users/me` only from the pinned broker leaf (routes.py; one
  origin keeps the providerInstance/endpointId/origin/image binding). One request per connection, Content-Length
  bodies only, no keep-alive, no pipelining. Every other route is 404.
* admin listener (uvicorn, TLS 1.3, client certificate required, separate CA): ingestion and administration for the
  seeding operator. Search never runs there: the patched retrieval refuses any search without a gate admission.

Search flow: verify token (signature, issuer, kid, audience, expiry, cnf = presenting peer, rqd = received bytes,
scd = scope) -> compare the body with the token scope -> fingerprint of the presented bearer (must be the JWT the
issuance behind R verified) -> A: `spend_brain_admission` commits under the shared
gate/keys lock order -> `witness_brain_admission` in a later transaction must say `admitted` -> run Cognee with an
immutable admission context -> C: `check_brain_execution` (patched search.py) commits before the first protected
read -> the gate counts the read ops that reach a worker after C (recorder.listen_backend, after the worker reply
and collector ACK) -> E receipt only if a protected read started: `finish_brain_execution` with the operation observed for the
mode (entrypoints.json observed_reads; `unmatched` otherwise) and the digest of the exact response bytes -> release
the body only when the receipt is `timely`, the operation is the mode's and the status is 2xx. A lost ACK at any
step burns the token and releases nothing.
"""

from __future__ import annotations

import asyncio
import contextvars
import dataclasses
import hashlib
import json
import os
import ssl
import sys
import time

from . import recorder as _recorder
from . import routes as rt
from . import verify_token as vt

ADMISSION_HEADER = b"x-gogo-brain-admission"
MAX_HEAD = 16 * 1024
MAX_BODY = 64 * 1024
MAX_RESPONSE = 1_048_576 - 2_048
HEAD_TIMEOUT_S = 5.0
# Native auth on the gate listener: real Cognee password login and bearer self-read, bounded per call and in number.
AUTH_TIMEOUT_S = 10.0
MAX_AUTH_RESPONSE = 32 * 1024
MAX_CONCURRENT_LOGINS = 2
# Only these request headers reach Cognee on an auth route: no cookie session, no client identity header.
AUTH_HEADERS = {b"content-type", b"content-length", b"authorization"}
# Identity a client might assert in headers. TLS and the token are the only identity sources here.
STRIPPED_HEADERS = {
    b"forwarded", b"x-forwarded-for", b"x-forwarded-host", b"x-forwarded-proto", b"x-real-ip", b"x-client-cert",
    b"x-ssl-client-cert", b"x-client-verify", b"x-original-forwarded-for", ADMISSION_HEADER,
}
MODES = ("CHUNKS", "CHUNKS_LEXICAL")
# E operation when reads started after C but did not follow the mode's observed_reads signature. Never a release.
UNMATCHED = "unmatched"


class GateDenied(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


@dataclasses.dataclass
class Admission:
    """Per-request admission context. Immutable inputs; `checked` flips once, when C committed."""

    reservation: str
    jti_digest: str
    dispatch: str
    dataset: str
    mode: str
    top_k: int
    checked: bool = False
    check_calls: int = 0
    # Read ops (session class, op) that reached a worker after C committed, in order (F-03 E evidence).
    reads: list[tuple[str, int] | tuple[str, int, str]] = dataclasses.field(default_factory=list)


_ADMISSION: contextvars.ContextVar[Admission | None] = contextvars.ContextVar("gogo_f05_admission", default=None)


def _env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"F05 gate: missing {name}")
    return value


def _read(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


@dataclasses.dataclass(frozen=True)
class Config:
    gate_host: str
    gate_port: int
    gate_cert: str
    gate_key: str
    receiver_ca: str
    broker_ca: str
    peers: rt.Peers
    admin_host: str
    admin_port: int
    admin_cert: str
    admin_key: str
    admin_ca: str
    issuer: str
    kid: str
    audience: str
    public_key: object
    pg_dsn: str
    pg_ca: str | None
    operations: dict[str, str]
    read_ops: dict[str, frozenset[int]]
    signatures: dict[str, dict]

    @staticmethod
    def load() -> "Config":
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        entrypoints = json.loads(_read(_env("F05_ENTRYPOINTS")))
        operations = {mode: entrypoints["modes"][mode]["backend_operation"] for mode in MODES}
        read_ops = {session: frozenset(ops) for session, ops in entrypoints["recorder"]["read_ops"].items()}
        signatures = {mode: entrypoints["modes"][mode]["observed_reads"] for mode in MODES}
        return Config(
            gate_host=_env("F05_GATE_HOST"), gate_port=int(_env("F05_GATE_PORT")),
            gate_cert=_env("F05_GATE_CERT"), gate_key=_env("F05_GATE_KEY"), receiver_ca=_env("F05_RECEIVER_CA"),
            broker_ca=_env("F05_BROKER_CA"),
            peers=rt.Peers.parse(_env("F05_RECEIVER_PEERS"), _env("F05_BROKER_PEERS")),
            admin_host=_env("F05_ADMIN_HOST"), admin_port=int(_env("F05_ADMIN_PORT")),
            admin_cert=_env("F05_ADMIN_CERT"), admin_key=_env("F05_ADMIN_KEY"), admin_ca=_env("F05_ADMIN_CA"),
            issuer=_env("F05_ADMISSION_ISSUER"), kid=_env("F05_ADMISSION_KID"), audience=_env("F05_ADMISSION_AUDIENCE"),
            public_key=load_pem_public_key(_read(_env("F05_ADMISSION_PUBLIC_KEY"))),
            pg_dsn=_read(_env("F05_PG_DSN_FILE")).decode("utf-8").strip(), pg_ca=os.environ.get("F05_PG_CA") or None,
            operations=operations, read_ops=read_ops, signatures=signatures,
        )


_CONFIG: Config | None = None


def _config() -> Config:
    if _CONFIG is None:
        raise GateDenied(503)
    return _CONFIG


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


async def _pg():
    import asyncpg

    config = _config()
    ssl_context = None
    if config.pg_ca:
        ssl_context = ssl.create_default_context(cafile=config.pg_ca)
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
    return await asyncpg.connect(config.pg_dsn, ssl=ssl_context, timeout=5, command_timeout=30,
                                 server_settings={"application_name": "gogo-f05-gate"})


async def _committed(query: str, *args):
    """One statement in its own READ COMMITTED transaction. Any error, including a lost COMMIT ACK, raises."""
    connection = await _pg()
    try:
        async with connection.transaction(isolation="read_committed"):
            return await connection.fetch(query, *args)
    finally:
        await connection.close()


# ---- hooks called from the patched Cognee source (retrieval.patch) ----

def _permission_denied():
    from cognee.modules.users.exceptions import PermissionDeniedError

    return PermissionDeniedError(message="search requires a GoGo admission")


def refuse_unscoped() -> None:
    raise _permission_denied()


async def check_execution(*, dataset_id, query_type, top_k, node_type, node_name, only_context, session_id,
                          retriever_specific_config, include_references) -> None:
    """C. Called inside the dataset context, before the first protected read of that dataset."""
    admission = _ADMISSION.get()
    mode = getattr(query_type, "value", None)
    if (admission is None or admission.check_calls != 0 or mode not in MODES or mode != admission.mode
            or str(dataset_id) != admission.dataset or top_k != admission.top_k or node_name
            or getattr(node_type, "__name__", None) != "NodeSet" or only_context or session_id
            or retriever_specific_config):
        raise _permission_denied()
    admission.check_calls += 1
    rows = await _committed("SELECT v2.check_brain_execution($1::uuid, $2, $3) AS ok",
                            admission.reservation, admission.jti_digest, admission.mode)
    if len(rows) != 1 or rows[0]["ok"] is not True:
        raise _permission_denied()
    admission.checked = True
    del include_references  # Chunk evidence reads no backend; accepted as Cognee's default.


def _observe_backend(session: str, op: int, signal: str | None) -> None:
    """recorder.listen_backend subscriber: a read op that reaches a worker after C is this admission's E evidence."""
    admission = _ADMISSION.get()
    config = _CONFIG
    if admission is None or not admission.checked or config is None:
        return
    if op in config.read_ops.get(session, frozenset()):
        admission.reads.append((session, op, signal) if signal else (session, op))


_recorder.listen_backend(_observe_backend)


def observed_operation(config: Config, mode: str, reads: list[tuple[str, int] | tuple[str, int, str]]) -> str | None:
    """None when no protected read started (no E). The mode's backend_operation when the reads follow its
    observed_reads signature (first read, then each listed read in order, none of the absent reads);
    UNMATCHED otherwise."""
    if not reads:
        return None
    signature = config.signatures[mode]
    first = tuple(signature["first"])
    absent = {tuple(step) for step in signature.get("absent", [])}
    if reads[0] != first or any(read in absent for read in reads):
        return UNMATCHED
    rest = iter(reads[1:])
    for step in signature.get("then", []):
        if not any(read == tuple(step) for read in rest):
            return UNMATCHED
    return config.operations[mode]


def require_checked(query_type, dataset) -> None:
    admission = _ADMISSION.get()
    if (admission is None or not admission.checked or getattr(query_type, "value", None) != admission.mode
            or dataset is None or str(getattr(dataset, "id", "")) != admission.dataset):
        raise _permission_denied()


# ---- strict HTTP/1.1 front for the gate listener ----

@dataclasses.dataclass
class Request:
    method: str
    path: str
    headers: list[tuple[bytes, bytes]]
    body: bytes


def _header(headers: list[tuple[bytes, bytes]], name: bytes) -> bytes | None:
    values = [value for key, value in headers if key == name]
    if len(values) > 1:
        raise GateDenied(400)
    return values[0] if values else None


async def _read_request(reader: asyncio.StreamReader) -> Request:
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEAD_TIMEOUT_S)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError) as error:
        raise GateDenied(400) from error
    if len(head) > MAX_HEAD:
        raise GateDenied(431)
    lines = head[:-4].split(b"\r\n")
    parts = lines[0].split(b" ")
    if len(parts) != 3 or parts[2] != b"HTTP/1.1":
        raise GateDenied(400)
    headers: list[tuple[bytes, bytes]] = []
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        if not sep or not name or name != name.strip() or b" " in name:
            raise GateDenied(400)
        headers.append((name.lower(), value.strip()))
    if _header(headers, b"transfer-encoding") is not None:
        raise GateDenied(400)
    length = _header(headers, b"content-length")
    size = 0
    if length is not None:
        if not length.isdigit() or len(length) > 6:
            raise GateDenied(400)
        size = int(length)
    if size > MAX_BODY:
        raise GateDenied(413)
    try:
        body = await asyncio.wait_for(reader.readexactly(size), HEAD_TIMEOUT_S) if size else b""
    except (asyncio.IncompleteReadError, asyncio.TimeoutError) as error:
        raise GateDenied(400) from error
    return Request(parts[0].decode("ascii"), parts[1].decode("ascii"), headers, body)


async def _call_app(app, request: Request, peer: tuple | None, allowed: set[bytes] | None = None,
                    limit: int = MAX_RESPONSE) -> tuple[int, list, bytes]:
    headers = [(k, v) for k, v in request.headers
               if k not in STRIPPED_HEADERS and (allowed is None or k in allowed)]
    scope = {
        "type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1",
        "method": request.method, "scheme": "https", "path": request.path, "raw_path": request.path.encode("ascii"),
        "query_string": b"", "root_path": "", "headers": headers, "client": peer, "server": None,
        "gogo_f05_listener": "gate",
    }
    # Recorder correlation (recorder.CORRELATION_SCOPE_KEY): the raw token, unverified, for the recorder only.
    admission = _header(request.headers, ADMISSION_HEADER)
    if admission:
        scope["gogo_f05_admission"] = admission
    delivered = False

    async def receive():
        nonlocal delivered
        if delivered:
            await asyncio.Event().wait()
        delivered = True
        return {"type": "http.request", "body": request.body, "more_body": False}

    status = 500
    response_headers: list = []
    chunks: list[bytes] = []
    size = 0

    async def send(message):
        nonlocal status, response_headers, size
        if message["type"] == "http.response.start":
            status = int(message["status"])
            response_headers = list(message.get("headers") or [])
        elif message["type"] == "http.response.body":
            body = message.get("body", b"")
            size += len(body)
            if size > limit:
                raise GateDenied(502)
            chunks.append(body)

    await app(scope, receive, send)
    return status, response_headers, b"".join(chunks)


def _write(writer: asyncio.StreamWriter, status: int, body: bytes = b"", content_type: bytes | None = None) -> None:
    lines = [f"HTTP/1.1 {status} {'OK' if status == 200 else 'GoGo'}".encode("ascii"),
             b"connection: close", f"content-length: {len(body)}".encode("ascii")]
    if content_type and body:
        lines.append(b"content-type: " + content_type)
    writer.write(b"\r\n".join(lines) + b"\r\n\r\n" + body)


def _parse_search(body: bytes) -> dict:
    try:
        value = json.loads(body.decode("utf-8", errors="strict"), object_pairs_hook=vt._strict_object)
    except (ValueError, UnicodeDecodeError, vt.Denied) as error:
        raise GateDenied(400) from error
    if (not isinstance(value, dict) or list(value) != ["datasetIds", "searchType", "query", "topK"]
            or not isinstance(value["datasetIds"], list) or len(value["datasetIds"]) != 1
            or value["searchType"] not in MODES or type(value["topK"]) is not int):
        raise GateDenied(400)
    # The receiver accepts only the canonical encoding; so does the gate.
    if json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8") != body:
        raise GateDenied(400)
    return value


async def _search(app, request: Request, peer_der: bytes | None, peer: tuple | None) -> tuple[int, bytes, bytes | None]:
    config = _config()
    token = _header(request.headers, ADMISSION_HEADER)
    if not token or not peer_der or request.method != "POST":
        raise GateDenied(403)
    try:
        claims = vt.verify(token.decode("ascii"), public_key=config.public_key, kid=config.kid, issuer=config.issuer,
                           audience=config.audience, request_bytes=request.body, peer_der=peer_der,
                           now_ms=_now_ms())
    except (vt.Denied, UnicodeDecodeError) as error:
        raise GateDenied(403) from error
    body = _parse_search(request.body)
    scope = claims["scp"]
    if (body["datasetIds"][0] != scope["datasetId"] or body["searchType"] != scope["searchMode"]
            or body["topK"] != scope["topK"]):
        raise GateDenied(403)
    jti_digest = vt.jti_digest(claims["jti"])
    # F-01: the bearer Cognee will authenticate must be the JWT the issuance behind R verified. Its fingerprint goes
    # into A, so a missing or different native credential burns nothing under the original principal.
    bearer = _header(request.headers, b"authorization")
    if bearer is None or not bearer.startswith(b"Bearer ") or len(bearer) == len(b"Bearer "):
        raise GateDenied(403)
    bearer_fingerprint = hashlib.sha256(bearer[len(b"Bearer "):]).hexdigest()
    # A. The spend commit orders this admission against revoke; only the winner gets a row.
    try:
        spent = await _committed(
            "SELECT * FROM v2.spend_brain_admission($1::uuid, $2, $3, $4, $5, $6, $7, $8::uuid, $9)",
            claims["rsv"], jti_digest, claims["rqd"], claims["cnf"], claims["scd"], scope["searchMode"],
            scope["topK"], scope["datasetId"], bearer_fingerprint)
    except Exception as error:
        raise GateDenied(503) from error
    if len(spent) != 1:
        raise GateDenied(403)
    # Witness in a later transaction: its sample bounds the spend commit from above.
    try:
        witnessed = await _committed("SELECT v2.witness_brain_admission($1::uuid, $2) AS outcome",
                                     claims["rsv"], jti_digest)
    except Exception as error:
        raise GateDenied(503) from error
    if len(witnessed) != 1 or witnessed[0]["outcome"] != "admitted":
        raise GateDenied(504)
    admission = Admission(reservation=claims["rsv"], jti_digest=jti_digest, dispatch=claims["dsp"],
                          dataset=scope["datasetId"], mode=scope["searchMode"], top_k=scope["topK"])
    reset = _ADMISSION.set(admission)
    failure: GateDenied | None = None
    try:
        status, headers, result = await _call_app(app, request, peer)
    except GateDenied as denied:
        failure, status, headers, result = denied, denied.status, [], b""
    except Exception:
        failure, status, headers, result = GateDenied(503), 503, [], b""
    finally:
        _ADMISSION.reset(reset)
    if not admission.checked:
        # C never committed, so no protected read was allowed. Nothing to release.
        return (status if status >= 400 else 503), b"", None
    operation = observed_operation(config, admission.mode, admission.reads)
    if operation is None:
        # C committed without a confirmed worker read. An audited attempt alone cannot finalize E.
        return (status if status >= 400 else 503), b"", None
    try:
        finished = await _committed(
            "SELECT * FROM v2.finish_brain_execution($1::uuid, $2, $3, $4)", admission.reservation, jti_digest,
            operation, hashlib.sha256(result).hexdigest())
    except Exception as error:
        raise GateDenied(503) from error
    if len(finished) != 1 or finished[0]["outcome"] != "timely":
        return 504, b"", None
    if failure is not None:
        raise failure
    if operation != config.operations[admission.mode]:
        return 502, b"", None
    if not 200 <= status <= 299:
        return status, b"", None
    content_type = next((v for k, v in headers if k.lower() == b"content-type"), b"application/json")
    return status, result, content_type


_LOGINS: asyncio.Semaphore | None = None


async def _native_auth(app, request: Request, route: str, peer: tuple | None) -> tuple[int, bytes, bytes | None]:
    """Login and self-read for the pinned broker (routes.classify already checked peer, method, body and bearer).
    The credential and the issued JWT pass through in memory only: no log line, and the recorder keeps digests."""
    global _LOGINS
    if route == rt.LOGIN:
        if _header(request.headers, b"content-type") != b"application/x-www-form-urlencoded":
            raise GateDenied(415)
        if _LOGINS is None:
            _LOGINS = asyncio.Semaphore(MAX_CONCURRENT_LOGINS)
        if _LOGINS.locked():
            raise GateDenied(429)
        async with _LOGINS:
            call = _call_app(app, request, peer, AUTH_HEADERS, MAX_AUTH_RESPONSE)
            status, headers, body = await asyncio.wait_for(call, AUTH_TIMEOUT_S)
    else:
        call = _call_app(app, request, peer, AUTH_HEADERS, MAX_AUTH_RESPONSE)
        status, headers, body = await asyncio.wait_for(call, AUTH_TIMEOUT_S)
    if status != 200:
        # Error bodies are never relayed; redirects are not followed by the broker either.
        return (status if 400 <= status <= 599 else 502), b"", None
    content_type = next((v for k, v in headers if k.lower() == b"content-type"), b"application/json")
    return 200, body, content_type


def _handler(app):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ssl_object = writer.get_extra_info("ssl_object")
        peer_der = ssl_object.getpeercert(binary_form=True) if ssl_object else None
        peer = writer.get_extra_info("peername")
        try:
            request = await _read_request(reader)
            try:
                route = rt.classify(request.method, request.path, peer_der, len(request.body),
                                    _header(request.headers, b"authorization") is not None, _config().peers)
            except rt.RouteDenied as denied:
                raise GateDenied(denied.status) from denied
            if route == rt.OPENAPI:
                status, headers, body = await _call_app(app, request, peer)
                content_type = next((v for k, v in headers if k.lower() == b"content-type"), None)
                _write(writer, status, body if status == 200 else b"", content_type)
            elif route == rt.SEARCH:
                status, body, content_type = await _search(app, request, peer_der, peer)
                _write(writer, status, body, content_type)
            else:
                status, body, content_type = await _native_auth(app, request, route, peer)
                _write(writer, status, body, content_type)
        except GateDenied as denied:
            _write(writer, denied.status)
        except asyncio.TimeoutError:
            _write(writer, 504)
        except Exception:
            _write(writer, 503)
        finally:
            try:
                await writer.drain()
            finally:
                writer.close()

    return handle


def _tls(cert: str, key: str, cas: tuple[str, ...], required: bool) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    # Chain validation only. Which leaf may use which route is routes.classify's decision, never the issuing CA.
    for ca in cas:
        context.load_verify_locations(cafile=ca)
    context.verify_mode = ssl.CERT_REQUIRED if required else ssl.CERT_OPTIONAL
    return context


async def _serve(config: Config) -> None:
    import uvicorn
    from cognee.api.client import app as cognee_app

    from . import recorder

    app = recorder.wrap(cognee_app)

    async def admin_app(scope, receive, send):
        if scope.get("type") == "http":
            scope = {**scope, "gogo_f05_listener": "admin"}
        await app(scope, receive, send)

    admin = uvicorn.Server(uvicorn.Config(
        admin_app, host=config.admin_host, port=config.admin_port, ssl_certfile=config.admin_cert,
        ssl_keyfile=config.admin_key, ssl_ca_certs=config.admin_ca, ssl_cert_reqs=ssl.CERT_REQUIRED,
        proxy_headers=False, server_header=False, log_level="error", lifespan="on", access_log=False))
    admin_task = asyncio.create_task(admin.serve())
    while not admin.started:
        if admin_task.done():
            raise SystemExit("F05 gate: admin listener failed to start")
        await asyncio.sleep(0.05)
    server = await asyncio.start_server(
        _handler(app), host=config.gate_host, port=config.gate_port,
        ssl=_tls(config.gate_cert, config.gate_key, (config.receiver_ca, config.broker_ca), required=False), limit=MAX_HEAD,
        ssl_handshake_timeout=5.0)
    async with server:
        await asyncio.gather(server.serve_forever(), admin_task)


def main() -> int:
    global _CONFIG
    _CONFIG = Config.load()
    from cognee.modules.migrations.startup import run_migrations

    failed = asyncio.run(run_migrations())
    if failed:
        print("F05 gate: data migrations failed; refusing to serve", file=sys.stderr)
        return 1
    asyncio.run(_serve(_CONFIG))
    return 0


if __name__ == "__main__":
    sys.exit(main())
