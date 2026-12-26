"""GoGo F-05 recorder (#576 B1). Stdlib only: cognee_db_workers/harness.py imports it in every process.

Independent of the gate. It observes two things inside the Cognee process and hands each event to the collector
(collector.py, a separate UID) before the observed step may continue:

* `entry` / `body` / `exit`: every HTTP request on every listener, with the digest of the bytes Cognee actually
  received and returned. The dispatch ID is read from the unverified admission token only to correlate; a request
  without one is recorded with `dispatch: null`.
* `backend`: every attempted handoff to a database worker (`SubprocessSession._issue`, `_issue_async`,
  `_raw_call_locked`, patched by retrieval.patch), including respawn replay.
* `backend_reply`: a worker answered the matching request. This confirms the handoff for the gate and oracle.

The collector acknowledges each event after fsync. A missing or broken collector makes `observe_backend` raise, so
backend I/O stops instead of going unrecorded; the run is then inconclusive, never silently complete.
"""

from __future__ import annotations

import base64
import contextvars
import hashlib
import json
import os
import socket
import threading
import time
import uuid

SOCKET_ENV = "F05_RECORDER_SOCKET"
ACK_TIMEOUT_S = 2.0
ADMISSION_HEADER = b"x-gogo-brain-admission"
# The gate strips the admission header before Cognee sees the request (no identity header reaches the app), so it
# hands the raw, unverified token to the recorder in this ASGI scope key instead. Correlation only; removed here.
CORRELATION_SCOPE_KEY = "gogo_f05_admission"

# Correlation only. Set by `wrap` from the raw request; the gate keeps its own verified context.
_CORRELATION: contextvars.ContextVar[dict | None] = contextvars.ContextVar("gogo_f05_recorder", default=None)


class RecorderUnavailable(RuntimeError):
    """The collector did not acknowledge an event. The observed step must not proceed."""


def _boot_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) if hasattr(time, "CLOCK_BOOTTIME") else time.monotonic_ns()


class _Channel:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._file = None
        self._seq = 0
        self._broken = False
        self.incarnation = str(uuid.uuid4())

    def _connect(self) -> None:
        path = os.environ.get(SOCKET_ENV)
        if not path:
            raise RecorderUnavailable("recorder socket not configured")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(ACK_TIMEOUT_S)
        sock.connect(path)
        self._sock = sock
        self._file = sock.makefile("rb")
        self._send({"kind": "hello", "pid": os.getpid(), "boot_id": _read_boot_id()})

    def _send(self, event: dict) -> None:
        self._seq += 1
        event = {"v": 1, "incarnation": self.incarnation, "seq": self._seq, "t_boot_ns": _boot_ns(),
                 "t_wall_ns": time.time_ns(), **event}
        line = json.dumps(event, separators=(",", ":"), sort_keys=True).encode("utf-8") + b"\n"
        assert self._sock is not None and self._file is not None
        self._sock.sendall(line)
        ack = self._file.readline()
        if ack != f"A {self._seq}\n".encode("ascii"):
            raise RecorderUnavailable("collector refused the event")

    def emit(self, event: dict) -> None:
        with self._lock:
            if self._broken:
                raise RecorderUnavailable("recorder channel broken")
            try:
                if self._sock is None:
                    self._connect()
                self._send(event)
            except Exception as error:
                # A gap is permanent for this incarnation: later events cannot repair a lost one.
                self._broken = True
                raise RecorderUnavailable(str(error)) from error


_CHANNEL = _Channel()


def _read_boot_id() -> str | None:
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as handle:
            return handle.read().strip()
    except OSError:
        return None


def _dispatch_from_token(raw: bytes | None) -> str | None:
    """Unverified read of `dsp` for correlation. Never an authorization input."""
    if not raw:
        return None
    try:
        payload = raw.decode("ascii").split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        value = claims.get("dsp") if isinstance(claims, dict) else None
        return value if isinstance(value, str) and len(value) == 36 else None
    except Exception:
        return None


# In-process subscribers to backend events (the gate's E evidence, #576 F-03). Each is called with the session class,
# op code and optional query signal after the collector acknowledges a correlated worker reply.
_BACKEND_LISTENERS: list = []


def listen_backend(listener) -> None:
    """Registers `listener(session_name, op, signal)` for every backend request in this process. Idempotent."""
    if listener not in _BACKEND_LISTENERS:
        _BACKEND_LISTENERS.append(listener)


# Pinned LadybugAdapter.get_filtered_graph_data nodes query for the lexical retriever.
_DOCUMENT_CHUNK_NODES = ("MATCH (n:Node) WHERE n.type IN $values_0_type RETURN n.id, "
                         "{ name: n.name, type: n.type, properties: n.properties }")


def observe_backend(session, request, *, answered=False) -> None:
    """Audit before queue handoff. Only a correlated worker reply witnesses execution."""
    correlation = _CORRELATION.get()
    name = type(session).__name__
    op = int(getattr(request, "op", -1))
    signal = None
    if answered and name == "KuzuSubprocessSession" and op == 12:
        args = request.args
        if (len(args) == 2 and isinstance(args[0], str) and " ".join(args[0].split()) == _DOCUMENT_CHUNK_NODES
                and args[1] == {"values_0_type": ["DocumentChunk"]}):
            signal = "document_chunk_nodes"
    _CHANNEL.emit({
        "kind": "backend_reply" if answered else "backend",
        "signal": signal,
        "session": name,
        "worker_pid": getattr(session, "pid", None),
        "op": op,
        "handle": getattr(request, "handle_id", None),
        "request": correlation["request"] if correlation else None,
        "dispatch": correlation["dispatch"] if correlation else None,
    })
    if answered:
        for listener in tuple(_BACKEND_LISTENERS):
            listener(name, op, signal)


def wrap(app):
    """Outermost ASGI wrapper, shared by every listener. Records digests of the exact request and response bytes."""

    async def recorded(scope, receive, send):
        if scope.get("type") != "http":
            return await app(scope, receive, send)
        headers = dict(scope.get("headers") or [])
        raw = scope.get(CORRELATION_SCOPE_KEY) or headers.get(ADMISSION_HEADER)
        scope = {key: value for key, value in scope.items() if key != CORRELATION_SCOPE_KEY}
        request_id = str(uuid.uuid4())
        correlation = {"request": request_id, "dispatch": _dispatch_from_token(raw)}
        token = _CORRELATION.set(correlation)
        inbound = hashlib.sha256()
        outbound = hashlib.sha256()
        state = {"in": 0, "out": 0, "status": None, "body_done": False}
        try:
            _CHANNEL.emit({"kind": "entry", "request": request_id, "dispatch": correlation["dispatch"],
                           "listener": scope.get("gogo_f05_listener", "unknown"), "method": scope.get("method"),
                           "path": scope.get("path")})

            async def counted_receive():
                message = await receive()
                if message.get("type") == "http.request":
                    body = message.get("body", b"")
                    inbound.update(body)
                    state["in"] += len(body)
                    if not message.get("more_body", False) and not state["body_done"]:
                        state["body_done"] = True
                        _CHANNEL.emit({"kind": "body", "request": request_id, "bytes": state["in"],
                                       "digest": inbound.hexdigest()})
                return message

            async def counted_send(message):
                if message.get("type") == "http.response.start":
                    state["status"] = message.get("status")
                elif message.get("type") == "http.response.body":
                    body = message.get("body", b"")
                    outbound.update(body)
                    state["out"] += len(body)
                await send(message)

            await app(scope, counted_receive, counted_send)
        finally:
            try:
                _CHANNEL.emit({"kind": "exit", "request": request_id, "status": state["status"], "bytes": state["out"],
                               "digest": outbound.hexdigest()})
            finally:
                _CORRELATION.reset(token)

    return recorded
