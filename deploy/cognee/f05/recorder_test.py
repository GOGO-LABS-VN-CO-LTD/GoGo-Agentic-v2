"""Correlation test for recorder.py (#576 B1). Stdlib only: `python3 -I -B recorder_test.py` on the host; the image
build runs it too.

The gate strips the admission header before Cognee sees the request, so the recorder cannot read the dispatch from
the headers it is handed. The gate passes the raw (unverified) token in the ASGI scope key CORRELATION_SCOPE_KEY;
the recorder must correlate `entry` and `backend` events with that dispatch and must not hand the key on to Cognee.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import pathlib
import socket
import sys
import tempfile
import threading

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

DISPATCH = "9b1a8d0e-4b8f-4d2a-8e0c-6a5f1d2e3c4b"


def _token(dispatch: str) -> bytes:
    encode = lambda value: base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=")  # noqa: E731
    return encode({"alg": "EdDSA"}) + b"." + encode({"dsp": dispatch}) + b".sig"


def _collector(path: str, events: list[dict]) -> socket.socket:
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(1)

    def serve() -> None:
        connection, _ = server.accept()
        stream = connection.makefile("rb")
        for line in stream:
            event = json.loads(line)
            events.append(event)
            connection.sendall(f"A {event['seq']}\n".encode("ascii"))

    threading.Thread(target=serve, daemon=True).start()
    return server


def main() -> int:
    events: list[dict] = []
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "recorder.sock")
        server = _collector(path, events)
        os.environ["F05_RECORDER_SOCKET"] = path
        import recorder

        seen_scopes: list[dict] = []
        heard: list[tuple[str, int]] = []
        recorder.listen_backend(lambda session, op, signal: heard.append((session, op)))

        async def cognee(scope, receive, send):
            seen_scopes.append(scope)
            await receive()
            worker = type("LanceDBSubprocessSession", (), {"pid": 7})()
            request = type("R", (), {"op": 131})()
            recorder.observe_backend(worker, request)
            assert heard == [] and events[-1]["kind"] == "backend"
            recorder.observe_backend(worker, request, answered=True)
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"[]"})

        app = recorder.wrap(cognee)
        key = getattr(recorder, "CORRELATION_SCOPE_KEY", "gogo_f05_admission")
        # As the gate calls it: admission header stripped, raw token only in the correlation scope key.
        scope = {"type": "http", "method": "POST", "path": "/api/v1/search", "headers": [(b"content-type", b"x")],
                 "gogo_f05_listener": "gate", key: _token(DISPATCH)}

        async def receive():
            return {"type": "http.request", "body": b"{}", "more_body": False}

        async def send(_message):
            return None

        asyncio.run(app(scope, receive, send))
        server.close()
    entry = next(event for event in events if event["kind"] == "entry")
    backend = next(event for event in events if event["kind"] == "backend")
    assert entry["dispatch"] == DISPATCH, f"entry dispatch {entry['dispatch']!r}"
    assert backend["dispatch"] == DISPATCH, f"backend dispatch {backend['dispatch']!r}"
    assert backend["request"] == entry["request"]
    assert key not in seen_scopes[0], "the raw token must not reach Cognee"
    # The in-process listener (the gate's E evidence) hears the acknowledged backend request, once.
    assert heard == [("LanceDBSubprocessSession", 131)], f"listener heard {heard!r}"
    print("F05 recorder: correlation ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
