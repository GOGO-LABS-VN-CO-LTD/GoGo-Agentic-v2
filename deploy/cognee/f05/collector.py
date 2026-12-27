"""GoGo F-05 collector (#576 B1). Stdlib only. Runs as its own UID in its own container.

Serve mode appends every recorder event to an append-only JSONL log, fsyncs, then acknowledges it. A recorder
incarnation must start at seq 1 and never skip; a gap is written to the log and the connection is closed, so the
recorder stops backend I/O. Nothing is ever rewritten: the log is opened O_APPEND and created exclusively per run.

Summary mode reads a log and reports per-dispatch E counts (backend reads), uncorrelated reads, restarts and a
completeness verdict. Any gap, unknown op, malformed line or overlapping uncorrelated read makes it `inconclusive`.

    collector.py serve --socket PATH --log PATH --run RUN_ID
    collector.py summarize --log PATH
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import socketserver
import sys
import threading
import time

# Worker ops that read dataset storage (cognee_db_workers/{kuzu,lancedb}_protocol.py, pinned in entrypoints.json).
READ_OPS = {
    "KuzuSubprocessSession": {12},
    "LanceDBSubprocessSession": {110, 112, 120, 121, 126, 130, 131},
}
KNOWN_OPS = {
    "KuzuSubprocessSession": {1, 2, 3, 10, 11, 12, 20, 21},
    "LanceDBSubprocessSession": {100, 110, 111, 112, 113, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132},
}
MAX_LINE = 64 * 1024


class _Log:
    def __init__(self, path: str, run: str) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | os.O_NOFOLLOW
        self._fd = os.open(path, flags, 0o644)  # world-readable: the host suite reads it; only UID 2000 writes
        self._lock = threading.Lock()
        self._sequence = 0
        self.write({"kind": "collector_start", "run": run, "boot_id": _boot_id(), "pid": os.getpid()})

    def write(self, record: dict) -> int:
        with self._lock:
            self._sequence += 1
            line = json.dumps({"collector_seq": self._sequence, "t_boot_ns": _boot_ns(), **record},
                              separators=(",", ":"), sort_keys=True).encode("utf-8") + b"\n"
            view = memoryview(line)
            while view:
                written = os.write(self._fd, view)
                view = view[written:]
            os.fsync(self._fd)
            return self._sequence


def _boot_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) if hasattr(time, "CLOCK_BOOTTIME") else time.monotonic_ns()


def _boot_id() -> str | None:
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as handle:
            return handle.read().strip()
    except OSError:
        return None


def serve(socket_path: str, log_path: str, run: str) -> None:
    log = _Log(log_path, run)
    connection_ids = iter(range(1, 1 << 62))

    class Handler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            connection = next(connection_ids)
            expected = 1
            incarnation = None
            log.write({"kind": "connect", "connection": connection})
            try:
                while True:
                    line = self.rfile.readline(MAX_LINE + 1)
                    if not line:
                        log.write({"kind": "disconnect", "connection": connection, "incarnation": incarnation})
                        return
                    try:
                        event = json.loads(line)
                    except ValueError:
                        log.write({"kind": "gap", "connection": connection, "reason": "malformed"})
                        return
                    if not isinstance(event, dict) or len(line) > MAX_LINE or event.get("v") != 1:
                        log.write({"kind": "gap", "connection": connection, "reason": "malformed"})
                        return
                    if incarnation is None:
                        incarnation = event.get("incarnation")
                    if event.get("incarnation") != incarnation or event.get("seq") != expected:
                        log.write({"kind": "gap", "connection": connection, "incarnation": incarnation,
                                   "expected": expected, "got": event.get("seq")})
                        return
                    log.write({"kind": "event", "connection": connection, "event": event})
                    self.wfile.write(f"A {expected}\n".encode("ascii"))
                    self.wfile.flush()
                    expected += 1
            except OSError:
                log.write({"kind": "gap", "connection": connection, "reason": "transport"})

    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    if os.path.lexists(socket_path):
        os.unlink(socket_path)
    with Server(socket_path, Handler) as server:
        # Group-connectable so the Cognee UID can write events; it can neither read nor alter the log.
        os.chmod(socket_path, 0o660)
        server.serve_forever()


def summarize(log_path: str) -> dict:
    reasons: list[str] = []
    requests: dict[str, dict] = {}
    dispatches: dict[str, dict] = {}
    uncorrelated: list[dict] = []
    incarnations: set[str] = set()
    starts = 0
    previous = 0
    with open(log_path, "rb") as handle:
        for raw in handle:
            try:
                record = json.loads(raw)
            except ValueError:
                reasons.append("malformed log line")
                break
            if record.get("collector_seq") != previous + 1:
                reasons.append("collector sequence gap")
            previous = record.get("collector_seq", previous)
            kind = record.get("kind")
            if kind == "collector_start":
                starts += 1
                if starts > 1:
                    reasons.append("collector restarted inside the run")
            elif kind == "gap":
                reasons.append("recorder gap")
            elif kind == "event":
                event = record["event"]
                incarnations.add(event.get("incarnation"))
                etype = event.get("kind")
                if etype == "entry":
                    requests[event["request"]] = {"dispatch": event.get("dispatch"), "start": event["t_boot_ns"],
                                                  "end": None, "path": event.get("path"),
                                                  "listener": event.get("listener")}
                elif etype == "body" and event.get("request") in requests:
                    requests[event["request"]]["digest"] = event.get("digest")
                elif etype == "exit" and event.get("request") in requests:
                    requests[event["request"]]["end"] = event["t_boot_ns"]
                    requests[event["request"]]["status"] = event.get("status")
                elif etype in ("backend", "backend_reply"):
                    session, op = event.get("session"), event.get("op")
                    if op not in KNOWN_OPS.get(session, set()):
                        reasons.append(f"unknown backend op {session}:{op}")
                        continue
                    if etype != "backend_reply" or op not in READ_OPS[session]:
                        continue
                    if event.get("dispatch"):
                        entry = dispatches.setdefault(event["dispatch"], {"reads": 0, "first_read_ns": None})
                        entry["reads"] += 1
                        entry["first_read_ns"] = entry["first_read_ns"] or event["t_boot_ns"]
                    else:
                        uncorrelated.append(event)
    # A read without a dispatch is attributed to the single request open at that instant, or counted as stray.
    stray = 0
    for event in uncorrelated:
        open_requests = [r for r in requests.values()
                         if r["start"] <= event["t_boot_ns"] and (r["end"] is None or event["t_boot_ns"] <= r["end"])]
        if len(open_requests) > 1:
            reasons.append("overlapping requests around an uncorrelated read")
        dispatch = open_requests[0]["dispatch"] if len(open_requests) == 1 else None
        if dispatch:
            entry = dispatches.setdefault(dispatch, {"reads": 0, "first_read_ns": None})
            entry["reads"] += 1
            entry["first_read_ns"] = entry["first_read_ns"] or event["t_boot_ns"]
        else:
            stray += 1
    if starts != 1:
        reasons.append("missing collector start")
    for dispatch, entry in dispatches.items():
        entry["executions"] = 1 if entry["reads"] else 0
        entry["requests"] = sum(1 for r in requests.values() if r["dispatch"] == dispatch)
    return {
        "verdict": "complete" if not reasons else "inconclusive",
        "reasons": sorted(set(reasons)),
        "restarts": max(0, len(incarnations) - 1),
        "dispatches": dispatches,
        "stray_reads": stray,
        "requests": [{"dispatch": r["dispatch"], "path": r["path"], "listener": r["listener"],
                      "status": r.get("status"), "digest": r.get("digest")} for r in requests.values()],
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="collector.py")
    sub = parser.add_subparsers(dest="mode", required=True)
    serve_args = sub.add_parser("serve")
    serve_args.add_argument("--socket", required=True)
    serve_args.add_argument("--log", required=True)
    serve_args.add_argument("--run", required=True)
    summary_args = sub.add_parser("summarize")
    summary_args.add_argument("--log", required=True)
    args = parser.parse_args(argv)
    if args.mode == "serve":
        serve(args.socket, args.log, args.run)
        return 0
    print(json.dumps(summarize(args.log), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
