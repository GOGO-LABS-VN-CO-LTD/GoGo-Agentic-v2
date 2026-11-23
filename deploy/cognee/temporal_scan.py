"""A3 S5 · BR-20 workflow manifest and history scan (design §3.4). Dormant control.

Control locks a manifest of every expected workflow per row before any start, records each runId from
the server's start acknowledgement, then, after the last workflow closes, independently pages through
all of visibility and every run's history and reconciles both directions against the manifest. The
scan decodes every Temporal Payload by its metadata encoding (base64 data, nested payloads, failure
details) and walks every other string field, then looks for the run's secrets, JWT-shaped values and
canaries. Output is redacted: digests, counts and ordinals only. Raw history and secrets never leave.

History shape is the proto JSON that `historyToJSON` in `@temporalio/common` 1.25.0 emits (and the
Temporal CLI `--output json`): string `eventId`, `EVENT_TYPE_*` enum names, base64 bytes. The PascalCase
form that `historyFromJSON` tolerates is also accepted for event types. Anything else is refused.

Structural problems (missing/extra/duplicate workflow, missing page, changed runId, unclosed run,
unknown encoding, start before lock) raise `Refused`: the run is invalid. A secret found is a finding,
returned as a count, which the BR-20 row turns into FAIL.
"""

import base64
import binascii
import hashlib
import importlib.util
import json
import re
from pathlib import Path

_spec = importlib.util.spec_from_file_location("cops", Path(__file__).resolve().parent / "cops.py")
cops = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cops)
Refused = cops.Refused

# BR-02/07/10/27/28 must own workflows; BR-20 only scans (design §3.4).
WORKFLOW_ROWS = ("BR-02", "BR-07", "BR-10", "BR-27", "BR-28")
SCAN_ROW = "BR-20"
NAMESPACE = re.compile(r"brain-real-\d+-\d+")
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
CLOSED_STATUS = {
    "WORKFLOW_EXECUTION_STATUS_COMPLETED": "EVENT_TYPE_WORKFLOW_EXECUTION_COMPLETED",
    "WORKFLOW_EXECUTION_STATUS_FAILED": "EVENT_TYPE_WORKFLOW_EXECUTION_FAILED",
    "WORKFLOW_EXECUTION_STATUS_CANCELED": "EVENT_TYPE_WORKFLOW_EXECUTION_CANCELED",
    "WORKFLOW_EXECUTION_STATUS_TERMINATED": "EVENT_TYPE_WORKFLOW_EXECUTION_TERMINATED",
    "WORKFLOW_EXECUTION_STATUS_TIMED_OUT": "EVENT_TYPE_WORKFLOW_EXECUTION_TIMED_OUT",
}
# The manifest declares no child or continue-as-new link, so the scenario allows none.
UNLINKED = {"EVENT_TYPE_START_CHILD_WORKFLOW_EXECUTION_INITIATED", "EVENT_TYPE_WORKFLOW_EXECUTION_CONTINUED_AS_NEW"}
# Payload encodings control can decode. Anything else (binary/protobuf, binary/encrypted, …) is invalid.
TEXT_ENCODINGS = {"json/plain", "json/protobuf", "binary/plain"}
MAX_DEPTH = 64
MAX_B64_DEPTH = 4
JWT = re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")
B64 = re.compile(r"(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# ------------------------------------------------------------------ manifest

def validate_manifest(manifest, run_id, candidate_sha):
    """Closed manifest: every workflow row owns ≥1 workflow, BR-20 scans exactly those rows, workflow
    IDs are unique and each has a task queue and its expected Activity types."""
    keys = {"version", "runId", "candidateSha", "namespace", "lockedAtNs", "rows"}
    if type(manifest) is not dict or set(manifest) != keys or manifest["version"] != 1 or type(manifest["version"]) is not int:
        raise Refused("manifest_shape")
    if manifest["runId"] != run_id or manifest["candidateSha"] != candidate_sha:
        raise Refused("manifest_other_run")
    if manifest["namespace"] != run_id or not NAMESPACE.fullmatch(manifest["namespace"]):
        raise Refused("manifest_namespace")  # one namespace per run, named after it
    if type(manifest["lockedAtNs"]) is not int or manifest["lockedAtNs"] <= 0:
        raise Refused("manifest_lock")
    rows = manifest["rows"]
    if type(rows) is not dict or set(rows) != set(WORKFLOW_ROWS) | {SCAN_ROW}:
        raise Refused("manifest_rows")
    if rows[SCAN_ROW] != {"scanOnly": True, "scans": list(WORKFLOW_ROWS)}:
        raise Refused("manifest_scan_row")
    seen = set()
    for row in WORKFLOW_ROWS:
        entry = rows[row]
        keys = {"workflows"}
        if row == "BR-10":
            keys.add("expectedDigest")
        if row == "BR-02":
            keys.add("deadlineNs")
        if type(entry) is not dict or set(entry) != keys or type(entry["workflows"]) is not list or not entry["workflows"]:
            raise Refused("manifest_row_without_workflow")
        if row == "BR-10" and not (type(entry["expectedDigest"]) is str and re.fullmatch(r"[0-9a-f]{64}", entry["expectedDigest"])):
            raise Refused("manifest_expected_digest")
        if row == "BR-02" and (type(entry["deadlineNs"]) is not int or entry["deadlineNs"] <= manifest["lockedAtNs"]):
            raise Refused("manifest_deadline")
        for workflow in entry["workflows"]:
            if type(workflow) is not dict or set(workflow) != {"subcase", "workflowId", "taskQueue", "activities"}:
                raise Refused("manifest_workflow_shape")
            if not all(type(workflow[key]) is str and IDENT.fullmatch(workflow[key]) for key in ("subcase", "workflowId", "taskQueue")):
                raise Refused("manifest_workflow_shape")
            # F-07: every expected Activity by type, participant and attempt (design §3.4), not a type set.
            activities = workflow["activities"]
            if type(activities) is not list or not activities:
                raise Refused("manifest_workflow_shape")
            for activity in activities:
                if type(activity) is not dict or set(activity) != {"type", "participant", "attempt"} \
                        or not all(type(activity[key]) is str and IDENT.fullmatch(activity[key]) for key in ("type", "participant")) \
                        or type(activity["attempt"]) is not int or activity["attempt"] < 1:
                    raise Refused("manifest_workflow_shape")
            if workflow["workflowId"] in seen:
                raise Refused("manifest_duplicate_workflow")
            seen.add(workflow["workflowId"])
    return _digest(manifest)


def manifest_workflows(manifest):
    return {workflow["workflowId"]: {**workflow, "row": row}
            for row in WORKFLOW_ROWS for workflow in manifest["rows"][row]["workflows"]}


def validate_starts(manifest, starts):
    """Each runId comes from the server's start acknowledgement. Control records the order lock → send
    start → receive ack (F-07): an ack after the lock does not prove the start was sent after it.
    Exactly one start per manifest workflow, no start for anything else."""
    workflows = manifest_workflows(manifest)
    if type(starts) is not list:
        raise Refused("start_record_shape")
    runs = {}
    for start in starts:
        if type(start) is not dict or set(start) != {"workflowId", "runId", "taskQueue", "sentAtNs", "ackAtNs", "source"}:
            raise Refused("start_record_shape")
        if start["source"] != "server-start-ack":
            raise Refused("start_not_from_server_ack")
        if start["workflowId"] not in workflows:
            raise Refused("start_outside_manifest")
        if start["workflowId"] in runs:
            raise Refused("start_duplicate")
        if type(start["runId"]) is not str or not IDENT.fullmatch(start["runId"]):
            raise Refused("start_record_shape")
        if type(start["sentAtNs"]) is not int or type(start["ackAtNs"]) is not int \
                or not manifest["lockedAtNs"] < start["sentAtNs"] < start["ackAtNs"]:
            raise Refused("start_before_manifest_lock")
        if start["taskQueue"] != workflows[start["workflowId"]]["taskQueue"]:
            raise Refused("start_task_queue_mismatch")
        runs[start["workflowId"]] = start["runId"]
    if set(runs) != set(workflows):
        raise Refused("start_missing")
    if len(set(runs.values())) != len(runs):
        raise Refused("start_duplicate_run")
    return runs


# ------------------------------------------------------------------ pagination

def _pages(pages, item_key, code):
    """Pages chain by token: page n requests the token page n-1 returned; only the last returns ''."""
    if type(pages) is not list or not pages:
        raise Refused(code)
    items, previous = [], ""
    for index, page in enumerate(pages):
        if type(page) is not dict or set(page) != {"pageToken", item_key, "nextPageToken"}:
            raise Refused(code)
        if page["pageToken"] != previous or type(page[item_key]) is not list or type(page["nextPageToken"]) is not str:
            raise Refused(code)
        last = index == len(pages) - 1
        if (page["nextPageToken"] == "") != last:
            raise Refused(code)  # a page is missing, or one past the end was invented
        previous = page["nextPageToken"]
        items.extend(page[item_key])
    return items


def _event_type(event):
    value = event.get("eventType")
    if type(value) is not str:
        raise Refused("history_event_shape")
    if value.startswith("EVENT_TYPE_"):
        return value
    if re.fullmatch(r"[A-Z][A-Za-z]+", value):
        return "EVENT_TYPE_" + re.sub(r"(?<!^)([A-Z])", r"_\1", value).upper()
    raise Refused("history_event_shape")


def _attributes(event, kind):
    """Exactly one attributes object, and it is the one the event type names."""
    words = kind[len("EVENT_TYPE_"):].lower().split("_")
    expected = words[0] + "".join(word.capitalize() for word in words[1:]) + "EventAttributes"
    keys = [key for key in event if key.endswith("EventAttributes")]
    if keys != [expected] or type(event[expected]) is not dict:
        raise Refused("history_event_shape")
    return event[expected]


# ------------------------------------------------------------------ payload decoding and leak scan

class _Scan:
    def __init__(self, secrets):
        if type(secrets) is not dict or not secrets:
            raise Refused("scan_secrets_missing")
        for kind, values in secrets.items():
            if type(kind) is not str or type(values) is not list or not values \
                    or not all(type(value) is str and len(value) >= 8 for value in values):
                raise Refused("scan_secrets_shape")
        self.secrets = secrets
        self.payloads = 0
        self.findings = {}

    def _hit(self, kind, where):
        key = f"{kind}@{where}"
        self.findings[key] = self.findings.get(key, 0) + 1

    def text(self, value, where, b64_depth=0):
        for kind, values in self.secrets.items():
            for secret in values:
                if secret in value:
                    self._hit(kind, where)
        if JWT.search(value):
            self._hit("jwt-shape", where)
        # A value that is itself base64 may hide a secret: decode strictly and scan again.
        if b64_depth < MAX_B64_DEPTH:
            for match in B64.finditer(value):
                try:
                    decoded = base64.b64decode(match.group(0), validate=True).decode("utf-8")
                except (binascii.Error, UnicodeDecodeError):
                    continue
                self.text(decoded, where, b64_depth + 1)

    def payload(self, payload, where, depth):
        metadata = payload.get("metadata")
        if type(metadata) is not dict or "encoding" not in metadata or set(payload) - {"metadata", "data", "externalPayloads"}:
            raise Refused("payload_shape")
        decoded_meta = {}
        for key, raw in metadata.items():
            try:
                decoded_meta[key] = base64.b64decode(raw, validate=True).decode("utf-8")
            except (TypeError, binascii.Error, UnicodeDecodeError):
                raise Refused("payload_metadata_undecodable") from None
            self.text(decoded_meta[key], where)
        encoding = decoded_meta["encoding"]
        raw = payload.get("data", "")
        if type(raw) is not str:
            raise Refused("payload_shape")
        try:
            data = base64.b64decode(raw, validate=True)
        except binascii.Error:
            raise Refused("payload_data_undecodable") from None
        if payload.get("externalPayloads"):
            raise Refused("payload_external_reference")  # bytes held elsewhere cannot be scanned here
        self.payloads += 1
        if encoding == "binary/null":
            if data:
                raise Refused("payload_null_with_data")
            return
        if encoding not in TEXT_ENCODINGS:
            raise Refused("payload_unknown_encoding")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise Refused("payload_undecodable") from None
        if not encoding.startswith("json/"):
            self.text(text, where)
            return
        try:
            nested = json.loads(text)
        except ValueError:
            raise Refused("payload_json_invalid") from None
        self.walk(nested, where, depth + 1)  # every key and string of the decoded value, once

    def walk(self, value, where, depth=0, proto=False, slot=False, user_metadata=False):
        """`proto`: walking Temporal proto JSON, where the fields that carry a Payload are known (F-08):
        each element of `payloads`, each value of `fields`/`indexedFields`, `encodedAttributes`, and user metadata summary/details. A
        value in such a slot without `metadata.encoding` is refused, never walked as plain JSON."""
        if depth > MAX_DEPTH:
            raise Refused("history_too_deep")
        if slot and not (type(value) is dict and type(value.get("metadata")) is dict and "encoding" in value["metadata"]):
            raise Refused("payload_without_encoding")
        if type(value) is dict:
            if "metadata" in value and type(value.get("metadata")) is dict and "encoding" in value["metadata"]:
                self.payload(value, where, depth)
                return
            for key, item in value.items():
                self.text(key, where)
                inner = _where(key, where)
                if proto and key == "payloads" and type(item) is list:
                    for element in item:
                        self.walk(element, inner, depth + 2, proto, True)
                elif proto and key in ("fields", "indexedFields") and type(item) is dict:
                    for name, element in item.items():
                        self.text(name, inner)
                        self.walk(element, inner, depth + 2, proto, True)
                else:
                    is_payload = proto and (key == "encodedAttributes" or (user_metadata and key in ("summary", "details")))
                    self.walk(item, inner, depth + 1, proto, is_payload, proto and key == "userMetadata")
        elif type(value) is list:
            for item in value:
                self.walk(item, where, depth + 1, proto)
        elif type(value) is str:
            self.text(value, where)
        elif value is not None and type(value) not in (int, float, bool):
            raise Refused("history_event_shape")


_LOCATIONS = ("input", "header", "memo", "heartbeat", "details", "result", "failure", "signal", "searchAttributes")


def _where(key, current):
    if current != "other":
        return current
    lowered = key.lower()
    for name in _LOCATIONS:
        if name.lower() in lowered:
            return name
    return current


def _contract():
    spec = importlib.util.spec_from_file_location("contract_v2", Path(__file__).resolve().parent / "contract_v2.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ------------------------------------------------------------------ the scan

def activity_inventory(events, workflow, audit):
    """Join each schedule and Started to control's durable participant readback for this run."""
    schedules, starts, inventory = {}, {}, {}
    for event in events:
        kind = _event_type(event)
        attrs = _attributes(event, kind)
        if kind == "EVENT_TYPE_ACTIVITY_TASK_SCHEDULED":
            schedules[event["eventId"]] = attrs
        elif kind == "EVENT_TYPE_ACTIVITY_TASK_STARTED":
            schedule = attrs.get("scheduledEventId")
            if type(schedule) is not str or schedule not in schedules or schedule in starts:
                raise Refused("history_activities_mismatch")
            starts[schedule] = attrs.get("attempt")
    if starts.keys() != schedules.keys():
        raise Refused("history_activity_start_missing")
    if type(audit) is not dict:
        raise Refused("history_participant_missing")
    for schedule, attrs in schedules.items():
        activity_id = attrs.get("activityId")
        if type(activity_id) is not str or activity_id in inventory:
            raise Refused("history_activities_mismatch")
        entry = audit.get(activity_id)
        if type(entry) is not dict or set(entry) != {"participant", "attempt"}:
            raise Refused("history_participant_missing")
        attempt = starts[schedule]
        name = attrs.get("activityType", {}).get("name")
        if type(name) is not str or type(attempt) is not int or type(entry["attempt"]) is not int \
                or entry["attempt"] != attempt or type(entry["participant"]) is not str:
            raise Refused("history_activities_mismatch")
        inventory[activity_id] = (name, entry["participant"], attempt)
    expected = [(a["type"], a["participant"], a["attempt"]) for a in workflow["activities"]]
    if inventory.keys() != audit.keys() or sorted(inventory.values()) != sorted(expected):
        raise Refused("history_activities_mismatch")
    return inventory


def scan(manifest, run_id, candidate_sha, starts, visibility_pages, histories, secrets, participants=None):
    """Reconcile visibility and every run's history with the locked manifest, decode every payload
    and count secret findings. Returns redacted counters and per-run history digests."""
    validate_manifest(manifest, run_id, candidate_sha)
    runs = validate_starts(manifest, starts)
    workflows = manifest_workflows(manifest)
    by_run = {run: workflow_id for workflow_id, run in runs.items()}
    visible = _pages(visibility_pages, "executions", "visibility_pagination")
    statuses = {}
    for execution in visible:
        if type(execution) is not dict or set(execution) != {"workflowId", "runId", "status", "taskQueue"}:
            raise Refused("visibility_record_shape")
        key = (execution["workflowId"], execution["runId"])
        if key in statuses:
            raise Refused("visibility_duplicate")
        if execution["workflowId"] not in workflows or by_run.get(execution["runId"]) != execution["workflowId"]:
            raise Refused("visibility_extra_or_run_changed")
        if execution["status"] not in CLOSED_STATUS:
            raise Refused("visibility_not_converged")
        if execution["taskQueue"] != workflows[execution["workflowId"]]["taskQueue"]:
            raise Refused("visibility_task_queue_mismatch")
        statuses[key] = execution["status"]
    if set(statuses) != {(workflow_id, run) for workflow_id, run in runs.items()}:
        raise Refused("visibility_missing")
    if type(histories) is not dict or set(histories) != set(by_run):
        raise Refused("history_missing_or_extra")
    if type(participants) is not dict or set(participants) != set(histories):
        raise Refused("history_participant_missing")
    scanner = _Scan(secrets)
    digests, events_total, pages_total = {}, 0, len(visibility_pages)
    for run, pages in histories.items():
        workflow = workflows.get(by_run.get(run))
        if workflow is None:
            raise Refused("history_missing_or_extra")
        events = _pages(pages, "events", "history_pagination")
        pages_total += len(pages)
        if not events:
            raise Refused("history_empty")
        for index, event in enumerate(events, start=1):
            if type(event) is not dict or event.get("eventId") != str(index):
                raise Refused("history_event_ids")
            kind = _event_type(event)
            attributes = _attributes(event, kind)
            if index == 1:
                if kind != "EVENT_TYPE_WORKFLOW_EXECUTION_STARTED" \
                        or attributes.get("taskQueue", {}).get("name") != workflow["taskQueue"]:
                    raise Refused("history_start_mismatch")
                for key in ("originalExecutionRunId", "firstExecutionRunId"):
                    if key in attributes and attributes[key] != run:
                        raise Refused("history_run_changed")
            if kind in UNLINKED:
                raise Refused("history_unlinked_child_or_continue")
            scanner.walk(event, "other", proto=True)
        terminal = _event_type(events[-1])
        if terminal != CLOSED_STATUS.get(statuses.get((by_run.get(run), run))):
            raise Refused("history_terminal_mismatch")
        activity_inventory(events, workflow, participants[run])
        digests[run] = {"row": workflow["row"], "workflowId": by_run[run], "runId": run, "historyDigest": _digest(events)}
        events_total += len(events)
    findings = sum(scanner.findings.values())
    return {
        "manifestDigest": _digest(manifest),
        "workflows": len(workflows),
        "histories": len(digests),
        "events": events_total,
        "pages": pages_total,
        "payloads": scanner.payloads,
        "findings": findings,
        "findingKinds": sorted(scanner.findings),
        "historyDigests": [digests[runs[workflow_id]] for workflow_id in sorted(workflows)],
    }


def scan_artifacts(directory, names, secrets):
    """Scan the staged artifact set (including the scanner's own redacted output) before publish. The
    names must be exactly the ten-file set (F-09); coverage is the set of files actually read."""
    _contract().validate_manifest(names)
    scanner = _Scan(secrets)
    scanned = set()
    for name in names:
        path = Path(directory) / name
        if path.is_symlink() or not path.is_file():
            raise Refused("artifact_missing")
        scanner.text(path.read_bytes().decode("utf-8", errors="replace"), "artifact")
        scanned.add(name)
    return {"files": len(scanned), "findings": sum(scanner.findings.values()), "findingKinds": sorted(scanner.findings)}
