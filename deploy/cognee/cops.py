"""C-OPS: versioned, sequenced, allowlisted control operations for brain-real (A3 rev2 §2).

The suite never holds the Docker socket. It asks for an operation by writing one small JSON
request per sequence number into its own tmpfs (`/work/ops/<seq>.json`). The host controller
reads requests in order, checks them against the per-row schedule, runs only enabled
operations, writes a filtered ack and appends a hash-chained journal (`control-ops.jsonl`).

Contract selection is made by trusted policy before dispatch (`contract-policy.json`). The
legacy contract keeps the six-file evidence set and the one-shot pause controller. The A3
revision 2 contract stays dormant until policy opens v2 admission (A3 S1 ships it closed).
"""

import hashlib
import json
import re
import sys
import time
from pathlib import Path

CONTRACT_VERSIONS = ("legacy", "a3-rev2")
PROTOCOL_VERSION = 1

# Per-row schedule: (operation, quota) in the only order the row may use them.
SCHEDULE = {
    "BR-02": (("stop", 1), ("start", 1)),
    "BR-09": (("pause", 1), ("unpause", 1)),
    # A3 S5 (design §3.3): control's two BR-10 operations. `grant-fence` holds the builder turn after
    # selection and one counted search, revokes the grant, records both revisions and the ack, then
    # releases. `reader-fault`/`reader-restore` hold and lift a fault on the critic's protected reader.
    # Schema-only: dormant until the S6 candidate and the real lane exist.
    "BR-10": (("grant-fence", 1), ("reader-fault", 1), ("reader-restore", 1)),
    "BR-16": (("jwt-fixture", 1),),
    "BR-18": (("probe", 2),),
    "BR-24": (("resource-mark", 1),),
    "BR-28": (("probe", 2),),
    "BR-32": (("restart", 4), ("arm", 4), ("probe", 8)),
}
# A3 S1 enables only operations whose control side exists. The rest are schema-only until
# their step (S2/S5/S7-C/S8) merges the executor, so a request for one is refused.
ENABLED = frozenset({"pause", "unpause", "resource-mark"})
# A3 S2 enables an operation for one row only: `probe` is shared with BR-28 (S7-C) and BR-32 (S8),
# which stay dormant. The BR-16 ack stays filtered; the fixture travels only in the protected
# scratch (fixture_scratch.py), never in the ack or the journal.
ENABLED_BY_ROW = frozenset({("BR-16", "jwt-fixture"), ("BR-18", "probe")})
# An S2 executor must return a receipt; an empty or wrong one is recorded as failed, never done
# (A3S2-F-09). The trusted executors live in s2_executors.py.
RECEIPT_KEYS = {"row", "op", "receiptDigest"}
# Typed, redacted evidence records control appends inside a row window (SA decision 3).
EVIDENCE_KINDS = frozenset({"side-door-cell", "side-door-verdict", "br16-observations", "br16-verdict",
                            "br18-delete", "br18-facts"})
EVIDENCE_MAX = 65536
REQUEST_KEYS = {"v", "seq", "row", "op"}


class Refused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def select_contract(policy_path):
    """Return the contract version chosen by trusted policy; v2 only when admission is open."""
    policy = json.loads(Path(policy_path).read_text())
    if type(policy) is not dict or set(policy) != {"version", "contractVersion", "v2Admission"} or policy["version"] != 1:
        raise Refused("invalid_contract_policy")
    version, admission = policy["contractVersion"], policy["v2Admission"]
    if version not in CONTRACT_VERSIONS or admission not in ("closed", "open"):
        raise Refused("invalid_contract_policy")
    if version == "a3-rev2" and admission != "open":
        raise Refused("contract_v2_dormant")
    return version


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def parse_request(raw):
    """Parse one request. Only the four allowlisted keys, no arguments, bounded size."""
    if type(raw) is not bytes or not 0 < len(raw) <= 256:
        raise Refused("invalid_request")
    try:
        request = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Refused("invalid_request") from None
    if type(request) is not dict or set(request) != REQUEST_KEYS or request["v"] != PROTOCOL_VERSION:
        raise Refused("invalid_request")
    if type(request["seq"]) is not int or request["seq"] < 1 or type(request["op"]) is not str:
        raise Refused("invalid_request")
    if type(request["row"]) is not str or not re.fullmatch(r"BR-\d{2}", request["row"]):
        raise Refused("invalid_request")
    return request


class Channel:
    """Sequence, schedule and journal state for one run. `execute` maps op name to a callable."""

    def __init__(self, run_id, candidate_sha, execute, journal, acks, clock=time.monotonic_ns, wall=time.time):
        if not re.fullmatch(r"brain-real-\d+-\d+", run_id) or not re.fullmatch(r"[a-f0-9]{40}", candidate_sha):
            raise Refused("invalid_run_binding")
        self.run_id, self.candidate_sha = run_id, candidate_sha
        self.execute, self.journal, self.acks = execute, Path(journal), Path(acks)
        self.clock, self.wall = clock, wall
        self.last_seq = 0
        self.used = {}
        self.previous = digest({"runId": run_id, "candidateSha": candidate_sha, "protocol": PROTOCOL_VERSION})
        self.count = 0
        self.closed = False
        # The active row and its window are set by control from its own row markers, never by the suite.
        self.active = None
        self.pending_seq = None

    def _append(self, record):
        record = {**record, "prev": self.previous}
        self.previous = digest(record)
        self.count += 1
        with self.journal.open("a") as output:
            output.write(json.dumps({**record, "digest": self.previous}, sort_keys=True, separators=(",", ":")) + "\n")

    def open_row(self, row):
        """Control opens a row window. Only one row is active at a time."""
        if self.closed or self.active is not None or not re.fullmatch(r"BR-\d{2}", row):
            raise Refused("row_window_invalid")
        self.active = row
        self._append({"type": "row", "row": row, "phase": "open", "atNs": self.clock(), "at": self.wall()})

    def close_row(self, row):
        if self.active != row:
            raise Refused("row_window_invalid")
        self.active = None
        self._append({"type": "row", "row": row, "phase": "close", "atNs": self.clock(), "at": self.wall()})

    def _check(self, request):
        if request["seq"] != self.last_seq + 1:
            raise Refused("sequence_gap_or_replay")
        # The suite's row label must match the row control has open right now.
        if request["row"] != self.active:
            raise Refused("row_not_active")
        schedule = SCHEDULE.get(request["row"])
        if schedule is None:
            raise Refused("row_has_no_operations")
        names = [name for name, _ in schedule]
        if request["op"] not in names:
            raise Refused("operation_not_in_row_schedule")
        quota = dict(schedule)[request["op"]]
        used = self.used.setdefault(request["row"], [])
        if used.count(request["op"]) >= quota:
            raise Refused("operation_quota_exceeded")
        # Order within the row: no earlier-listed op may still be unused once a later one runs.
        position = names.index(request["op"])
        if any(name not in used for name in names[:position]):
            raise Refused("operation_out_of_order")
        if request["op"] not in ENABLED and (request["row"], request["op"]) not in ENABLED_BY_ROW:
            raise Refused("operation_dormant")

    def handle(self, raw):
        """Handle one request. Every request, refused or done, is journaled and acked."""
        if self.closed:
            raise Refused("channel_closed")
        started, wall = self.clock(), self.wall()
        try:
            request = parse_request(raw)
        except Refused as error:
            self._append({"type": "refused", "seq": None, "row": None, "op": None, "code": error.code,
                          "startNs": started, "endNs": self.clock(), "at": wall, "requestDigest": hashlib.sha256(raw).hexdigest()})
            self.closed = True
            raise
        status, code = "done", None
        try:
            self._check(request)
            self.pending_seq = request["seq"]  # an executor may stamp its record with its own sequence
            result = self.execute[request["op"]]()
            if (request["row"], request["op"]) in ENABLED_BY_ROW and not _receipt_ok(result, request):
                status, code = "failed", "executor_receipt_invalid"
        except Refused as error:
            status, code = "refused", error.code
        except Exception:  # noqa: BLE001 - an executor failure is recorded, never echoed
            status, code = "failed", "executor_failed"
        self.last_seq = request["seq"]
        if status == "done":
            self.used.setdefault(request["row"], []).append(request["op"])
        self._append({"type": "op", "seq": request["seq"], "row": request["row"], "op": request["op"], "status": status,
                      "code": code, "startNs": started, "endNs": self.clock(), "at": wall, "requestDigest": digest(request)})
        # The ack carries only the filtered state the suite needs.
        ack = self.acks / f"{request['seq']}.json"
        ack.write_text(json.dumps({"seq": request["seq"], "status": status}, separators=(",", ":")) + "\n")
        if status != "done":
            self.closed = True
            raise Refused(code)
        return status

    def record(self, kind, row, payload):
        """Append one typed evidence record for the open row. Payloads are redacted facts: a value
        that looks like a JWT is refused before it reaches the journal."""
        if self.closed or self.active != row or kind not in EVIDENCE_KINDS:
            raise Refused("evidence_outside_row_window")
        text = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        if len(text) > EVIDENCE_MAX:
            raise Refused("evidence_too_large")
        if re.search(r"eyJ[A-Za-z0-9_-]{4,}", text):
            raise Refused("evidence_carries_token")
        self._append({"type": "evidence", "kind": kind, "row": row, "payload": payload, "payloadDigest": digest(payload),
                      "at": self.wall()})

    def seal(self):
        """Write the terminal record. A journal without it is not sealed and is invalid."""
        self._append({"type": "terminal", "count": self.count, "lastSeq": self.last_seq, "at": self.wall(),
                      "runId": self.run_id, "candidateSha": self.candidate_sha})
        self.closed = True
        return self.previous


def _receipt_ok(result, request):
    return type(result) is dict and set(result) == RECEIPT_KEYS and result["row"] == request["row"] \
        and result["op"] == request["op"] and type(result["receiptDigest"]) is str \
        and re.fullmatch(r"[a-f0-9]{64}", result["receiptDigest"]) is not None


def required_operations(row):
    """The operations a row must complete, in order, with each repeated to its quota."""
    return [name for name, quota in SCHEDULE.get(row, ()) for _ in range(quota)]


def verify_journal(text, run_id, candidate_sha, expected_rows):
    """Check control-ops.jsonl. Chain, record shape and the terminal seal are integrity: a break
    raises. Against the row plan, every expected row must have opened and closed, and inside its
    window must have completed exactly its scheduled operations; every op must carry the digest of
    its own request. Plan problems are returned, so a failed run's journal stays readable."""
    previous = digest({"runId": run_id, "candidateSha": candidate_sha, "protocol": PROTOCOL_VERSION})
    lines = text.splitlines()
    if not lines:
        raise Refused("journal_empty")
    shapes = {
        "op": {"type", "seq", "row", "op", "status", "code", "startNs", "endNs", "at", "requestDigest", "prev", "digest"},
        "refused": {"type", "seq", "row", "op", "code", "startNs", "endNs", "at", "requestDigest", "prev", "digest"},
        "row": {"type", "row", "phase", "atNs", "at", "prev", "digest"},
        "terminal": {"type", "count", "lastSeq", "at", "runId", "candidateSha", "prev", "digest"},
        "evidence": {"type", "kind", "row", "payload", "payloadDigest", "at", "prev", "digest"},
    }
    evidence = []
    last_seq, active, problems = 0, None, []
    opened_ns = None
    operation_ends = []
    done = {}
    windows = {}
    for index, line in enumerate(lines):
        try:
            record = json.loads(line)
        except ValueError:
            raise Refused("journal_not_json") from None
        if type(record) is not dict or record.get("type") not in shapes or set(record) != shapes[record["type"]]:
            raise Refused("journal_record_shape")
        if record["prev"] != previous or digest({k: v for k, v in record.items() if k != "digest"}) != record["digest"]:
            raise Refused("journal_chain_broken")
        previous = record["digest"]
        terminal = index == len(lines) - 1
        if record["type"] == "terminal":
            if not terminal or record["count"] != index or record["lastSeq"] != last_seq:
                raise Refused("journal_terminal_mismatch")
            if record["runId"] != run_id or record["candidateSha"] != candidate_sha:
                raise Refused("journal_other_run")
            continue
        if terminal:
            raise Refused("journal_not_sealed")
        if record["type"] == "row":
            at_ns = record["atNs"]
            if type(at_ns) is not int or at_ns < 0:
                raise Refused("journal_clock")
            if record["phase"] == "open" and active is None:
                active = record["row"]
                opened_ns = at_ns
                operation_ends.clear()
                windows[active] = windows.get(active, 0) + 1
            elif record["phase"] == "close" and active is not None and active == record["row"]:
                if at_ns < opened_ns:
                    raise Refused("journal_clock")
                for seq, end_ns in operation_ends:
                    if end_ns > at_ns:
                        problems.append(f"op_outside_row_window:{seq}")
                active = None
            else:
                problems.append(f"row_window_out_of_order:{record['row']}")
            continue
        if record["type"] == "evidence":
            if record["kind"] not in EVIDENCE_KINDS or record["payloadDigest"] != digest(record["payload"]):
                raise Refused("journal_evidence_shape")
            if record["row"] != active:
                problems.append(f"evidence_outside_row_window:{record['row']}")
            evidence.append({"kind": record["kind"], "row": record["row"], "payload": record["payload"]})
            continue
        if record["type"] == "refused":
            problems.append(f"request_refused:{record['code']}")
            continue
        if record["seq"] != last_seq + 1 or record["status"] not in ("done", "refused", "failed"):
            raise Refused("journal_sequence")
        start_ns, end_ns = record["startNs"], record["endNs"]
        if type(start_ns) is not int or type(end_ns) is not int or not 0 <= start_ns <= end_ns:
            raise Refused("journal_clock")
        last_seq = record["seq"]
        expected_digest = digest({"v": PROTOCOL_VERSION, "seq": record["seq"], "row": record["row"], "op": record["op"]})
        if record["requestDigest"] != expected_digest:
            problems.append(f"request_digest_mismatch:{record['seq']}")
        if active is None or record["row"] != active or start_ns < opened_ns:
            problems.append(f"op_outside_row_window:{record['seq']}")
        else:
            operation_ends.append((last_seq, end_ns))
        if record["status"] != "done":
            problems.append(f"op_{record['status']}:{record['row']}:{record['op']}:{record['code']}")
            continue
        done.setdefault(record["row"], []).append(record["op"])
    if active is not None:
        problems.append(f"row_not_closed:{active}")
    for row in sorted(set(done) | set(windows) | set(expected_rows)):
        if row not in expected_rows:
            problems.append(f"unexpected_row:{row}")
        elif windows.get(row) != 1:
            problems.append(f"row_window_count:{row}:{windows.get(row, 0)}")
        elif done.get(row, []) != required_operations(row):
            problems.append(f"row_operations_mismatch:{row}")
    return {"valid": not problems, "problems": problems, "ops": sum(map(len, done.values())), "lastSeq": last_seq,
            "terminalDigest": previous, "evidence": evidence}


if __name__ == "__main__":
    command = sys.argv[1:2]
    try:
        if command == ["select"]:
            print(select_contract(sys.argv[2]))
        else:
            raise SystemExit("usage: cops.py select <contract-policy.json>")
    except (Refused, OSError, ValueError, KeyError, TypeError) as error:
        raise SystemExit("contract selection refused: " + getattr(error, "code", "invalid_contract_policy")) from None
