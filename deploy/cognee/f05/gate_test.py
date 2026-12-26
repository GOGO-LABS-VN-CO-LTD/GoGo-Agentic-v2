"""E-evidence and bearer-binding test for gate.py (#576 B1 F-01, F-03). Stdlib only: `python3 -I -B gate_test.py` on
the host; the image build runs it too.

The gate's search path runs with a fake ledger (`_committed`), a fake token verifier and a fake Cognee app that calls
the real C hook (`check_execution`) and reports backend requests through the real recorder (to a fake collector), as
the patched harness does. It checks:

* F-03: an application error after C but before any protected read writes no E; E names the operation observed
  for the mode, never configuration; a read sequence off the mode's signature finishes E as `unmatched` and releases
  nothing; a failure after reads started still records E and releases nothing.
* F-01: the spend receives the fingerprint of the bearer actually presented; no bearer, no spend.
"""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import hashlib
import json
import os
import pathlib
import socket
import sys
import tempfile
import threading

HERE = pathlib.Path(__file__).resolve().parent
DATASET = "40970bfd-337f-45e5-9844-5df537179e54"
RESERVATION = "3f1b2c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
DISPATCH = "9b1a8d0e-4b8f-4d2a-8e0c-6a5f1d2e3c4b"
BEARER = b"provider.jwt.value"
KUZU, LANCE = "KuzuSubprocessSession", "LanceDBSubprocessSession"


def _package(directory: str) -> None:
    # The gate uses package-relative imports. In the image this file sits in /app/gogo_f05; on the host, link it.
    if HERE.name == "gogo_f05":
        sys.path.insert(0, str(HERE.parent))
        return
    os.symlink(HERE, os.path.join(directory, "gogo_f05"))
    sys.path.insert(0, directory)


def _collector(path: str, events: list) -> socket.socket:
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(1)

    def serve() -> None:
        connection, _ = server.accept()
        for line in connection.makefile("rb"):
            event = json.loads(line)
            events.append(event)
            connection.sendall(f"A {event['seq']}\n".encode("ascii"))

    threading.Thread(target=serve, daemon=True).start()
    return server


def main() -> int:
    with tempfile.TemporaryDirectory() as directory:
        _package(directory)
        path = os.path.join(directory, "recorder.sock")
        events = []
        server = _collector(path, events)
        os.environ["F05_RECORDER_SOCKET"] = path
        from gogo_f05 import gate, recorder

        entrypoints = json.loads((HERE / "entrypoints.json").read_text(encoding="utf-8")) if (HERE / "entrypoints.json").exists() \
            else json.loads(pathlib.Path("/opt/gogo-f05/entrypoints.json").read_text(encoding="utf-8"))
        modes = entrypoints["modes"]
        values = dict(
            gate_host="", gate_port=0, gate_cert="", gate_key="", receiver_ca="", broker_ca="", peers=None,
            admin_host="", admin_port=0, admin_cert="", admin_key="", admin_ca="", issuer="", kid="", audience="",
            public_key=None, pg_dsn="", pg_ca=None,
            operations={mode: modes[mode]["backend_operation"] for mode in gate.MODES},
            read_ops={session: frozenset(ops) for session, ops in entrypoints["recorder"]["read_ops"].items()},
            signatures={mode: modes[mode]["observed_reads"] for mode in gate.MODES})
        # Only the fields this gate's Config declares (the test also runs against earlier gates for RED evidence).
        gate._CONFIG = gate.Config(**{field.name: values[field.name] for field in dataclasses.fields(gate.Config)})
        calls: list[tuple[str, tuple]] = []

        async def committed(query: str, *args):
            name = query.split("v2.")[1].split("(")[0]
            calls.append((name, args))
            return {"spend_brain_admission": [{"spend_sequence": 1}], "witness_brain_admission": [{"outcome": "admitted"}],
                    "check_brain_execution": [{"ok": True}], "finish_brain_execution": [{"outcome": "timely"}]}[name]

        gate._committed = committed

        def claims(mode: str) -> dict:
            return {"rsv": RESERVATION, "jti": "A" * 43, "dsp": DISPATCH, "rqd": "0" * 64, "cnf": "1" * 64,
                    "scd": "2" * 64, "scp": {"datasetId": DATASET, "searchMode": mode, "topK": 1}}

        class QueryType:
            def __init__(self, value: str) -> None:
                self.value = value

        class NodeSet:
            pass

        # The worker receives (query, params) on Kuzu op 12.
        empty = ("MATCH (n:Node) RETURN true LIMIT 1;", {})
        filtered = ("MATCH (n:Node) WHERE n.type IN $values_0_type RETURN n.id, "
                    "{ name: n.name, type: n.type, properties: n.properties }", {"values_0_type": ["DocumentChunk"]})

        def worker_read(session, op, args=empty, *, fail=False):
            worker = type(session, (), {"pid": 1})()
            request = type("R", (), {"op": op, "args": args})()
            recorder.observe_backend(worker, request)
            if fail:
                raise OSError("first queue put failed")
            recorder.observe_backend(worker, request, answered=True)

        def app_for(mode: str, before: list, after: list, outcome):
            async def app(scope, receive, send):
                await receive()
                for session, op in before:
                    worker_read(session, op)
                await gate.check_execution(dataset_id=DATASET, query_type=QueryType(mode), top_k=1, node_type=NodeSet,
                                           node_name=None, only_context=False, session_id=None,
                                           retriever_specific_config=None, include_references=False)
                for read in after:
                    worker_read(*read, fail=outcome == "handoff_failed")
                if isinstance(outcome, Exception):
                    raise outcome
                await send({"type": "http.response.start", "status": outcome, "headers": []})
                await send({"type": "http.response.body", "body": b'{"r":1}' if outcome == 200 else b"error"})
            return app

        def run(mode: str, after: list, outcome, bearer: bytes | None = b"Bearer " + BEARER, before: list | None = None):
            calls.clear()
            gate.vt.verify = lambda *_args, **_kwargs: claims(mode)
            body = json.dumps({"datasetIds": [DATASET], "searchType": mode, "query": "q", "topK": 1},
                              separators=(",", ":")).encode("utf-8")
            headers = [(b"x-gogo-brain-admission", b"token")] + ([(b"authorization", bearer)] if bearer else [])
            request = gate.Request("POST", "/api/v1/search", headers, body)
            try:
                return asyncio.run(gate._search(app_for(mode, before or [], after, outcome), request, b"peer", None))
            except gate.GateDenied as denied:
                return ("denied", denied.status)

        finishes = lambda: [args for name, args in calls if name == "finish_brain_execution"]  # noqa: E731
        chunks, lexical = modes["CHUNKS"]["backend_operation"], modes["CHUNKS_LEXICAL"]["backend_operation"]

        assert run("CHUNKS", [(KUZU, 12)], "handoff_failed") == (503, b"", None), "failed handoff: no release"
        assert finishes() == [], "failed first handoff: no E"
        assert [event["kind"] for event in events if event["kind"].startswith("backend")] == ["backend"], events
        assert any(name == "check_brain_execution" for name, _ in calls), "C reached before handoff failure"
        assert run("CHUNKS_LEXICAL", [(KUZU, 12), (KUZU, 12)], 200) == (502, b"", None), "prefix alone"
        assert [args[2] for args in finishes()] == ["unmatched"]
        # F-03: application error after C, before the first protected read: no E, nothing released.
        assert run("CHUNKS", [], 500) == (500, b"", None), "error before the first read"
        assert finishes() == [], f"no E without a protected read, got {finishes()!r}"
        # A read that reached a worker before C is not E evidence for this admission.
        assert run("CHUNKS", [], 200, before=[(KUZU, 12)]) == (503, b"", None)
        assert finishes() == [], "reads before C are not E evidence"
        # The mode's signature: E names the observed operation and the body is released.
        status, body, _ = run("CHUNKS", [(KUZU, 12), (LANCE, 112), (LANCE, 131), (KUZU, 12)], 200)
        assert (status, body) == (200, b'{"r":1}'), (status, body)
        assert [args[2] for args in finishes()] == [chunks], finishes()
        status, body, _ = run("CHUNKS_LEXICAL", [(KUZU, 12), (KUZU, 12), (KUZU, 12, filtered)], 200)
        assert (status, body) == (200, b'{"r":1}') and [args[2] for args in finishes()] == [lexical], finishes()
        # Off-signature reads: E is recorded as `unmatched` and nothing is released.
        status, body, _ = run("CHUNKS_LEXICAL", [(KUZU, 12), (LANCE, 112), (KUZU, 12, filtered)], 200)
        assert (status, body) == (200, b'{"r":1}') and [args[2] for args in finishes()] == [lexical], "only op 131 tells CHUNKS"
        for mode, reads in (("CHUNKS", [(KUZU, 12), (KUZU, 12)]), ("CHUNKS_LEXICAL", [(KUZU, 12), (LANCE, 131), (KUZU, 12, filtered)]),
                            ("CHUNKS", [(LANCE, 131), (KUZU, 12)])):
            assert run(mode, reads, 200) == (502, b"", None), (mode, reads)
            assert [args[2] for args in finishes()] == ["unmatched"], finishes()
        # A failure after reads started still records E (work started) and releases nothing.
        assert run("CHUNKS", [(KUZU, 12), (LANCE, 131)], RuntimeError("cognee failed")) == ("denied", 503)
        assert [args[2] for args in finishes()] == [chunks], finishes()
        assert finishes()[0][3] == hashlib.sha256(b"").hexdigest(), "E binds the (empty) released bytes"
        # A non-2xx after reads: E recorded, status relayed without a body.
        assert run("CHUNKS", [(KUZU, 12), (LANCE, 131)], 409) == (409, b"", None) and len(finishes()) == 1

        # F-01: the spend binds the presented bearer; no bearer (or no token in it), no spend.
        run("CHUNKS", [(KUZU, 12), (LANCE, 131)], 200)
        spend = next(args for name, args in calls if name == "spend_brain_admission")
        assert len(spend) == 9 and spend[8] == hashlib.sha256(BEARER).hexdigest(), f"A receives the presented bearer fingerprint: {spend!r}"
        for bearer in (None, b"Bearer ", b"Basic " + base64.b64encode(b"user:pass")):
            assert run("CHUNKS", [], 200, bearer=bearer) == ("denied", 403), bearer
            assert not any(name == "spend_brain_admission" for name, _ in calls), "no spend without the bearer"
        server.close()
    print("F05 gate: E evidence and bearer binding ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
