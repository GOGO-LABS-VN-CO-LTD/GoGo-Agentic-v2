"""A3 revision 2 evidence contract: the ten-file set and closed schemas (design §2, §6.1).

Dormant under the legacy contract. `validate_v2` refuses unless trusted policy selected
`a3-rev2` before dispatch; the version is never inferred from which files are present.
"""

import hashlib
import importlib.util
import json
import math
import re
from pathlib import Path

_here = Path(__file__).resolve().parent


def _load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), _here / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cops = _load("cops")
sampler = _load("sampler")
gate0 = _load("gate0")
topology = _load("a3_topology")
br18 = _load("br18")
temporal = _load("temporal_scan")
Refused = cops.Refused

LEGACY_FILES = ("tap.log", "stats.jsonl", "cognee-redacted.log", "auth-posture.txt", "pin.json", "rebuild-time.json")
CONTROL_FILES = ("control-ops.jsonl", "partition-probe.json", "temporal.json", "resources.json")
TEN_FILES = LEGACY_FILES + CONTROL_FILES
DIGEST = re.compile(r"[a-f0-9]{64}")


def validate_manifest(names):
    """Exactly the ten names: no missing, extra or duplicate file."""
    if type(names) is not list or len(names) != len(set(names)):
        raise Refused("manifest_duplicate")
    if set(names) != set(TEN_FILES):
        raise Refused("manifest_missing_or_extra")


def _bound(value, run_id, candidate_sha, keys):
    if type(value) is not dict or set(value) != keys or type(value["version"]) is not int or value["version"] != 1:
        raise Refused("control_file_shape")
    if value["runId"] != run_id or value["candidateSha"] != candidate_sha:
        raise Refused("control_file_other_run")


VERDICTS = ("pass", "fail", "blocked")
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")


def _verdict(entry, keys):
    """A closed verdict object: `pass` carries no code, `fail` and `blocked` carry a code."""
    if type(entry) is not dict or set(entry) != keys or entry.get("verdict") not in VERDICTS:
        raise Refused("verdict_shape")
    if (entry["verdict"] == "pass") != (entry["code"] is None):
        raise Refused("verdict_code")
    if entry["code"] is not None and not (type(entry["code"]) is str and CODE.fullmatch(entry["code"])):
        raise Refused("verdict_code")


def _number(value):
    return type(value) in (int, float) and value >= 0


def validate_partition_probe(value, run_id, candidate_sha):
    _bound(value, run_id, candidate_sha, {"version", "runId", "candidateSha", "fixtures", "eventId", "probeInterval",
                                          "detectors", "e5Ref", "br18"})
    # A3 S2: the BR-18 before/after probes, delete event, redacted facts and verdict. The full
    # recomputation against the sealed journal is br18.validate_section (SA decision 3/4).
    if type(value["br18"]) is not dict or set(value["br18"]) != br18.SECTION_KEYS:
        raise Refused("partition_probe_br18")
    if type(value["eventId"]) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}", value["eventId"]):
        raise Refused("partition_probe_event_id")
    fixtures = value["fixtures"]
    if type(fixtures) is not list or not fixtures or len(set(fixtures)) != len(fixtures) \
            or not all(type(item) is int and item > 0 for item in fixtures):
        raise Refused("partition_probe_fixtures")
    interval = value["probeInterval"]
    if type(interval) is not list or len(interval) != 2 or not all(map(_number, interval)) or interval[1] <= interval[0]:
        raise Refused("partition_probe_interval")
    detectors = value["detectors"]
    if type(detectors) is not dict or set(detectors) != {"E1", "E2", "E3", "E4"}:
        raise Refused("partition_probe_detectors")
    for entry in detectors.values():
        _verdict(entry, {"verdict", "code"})
    if type(value["e5Ref"]) is not str or not DIGEST.fullmatch(value["e5Ref"]):
        raise Refused("partition_probe_e5")


TEMPORAL_ROW = {"verdict", "code", "activityIds", "participants", "auditDigest", "readbackDigest"}
# A3 S5 (design §3.4): the rows temporal.json may carry, and the redacted scan counters.
TEMPORAL_ROWS = ("BR-02", "BR-07", "BR-10", "BR-20", "BR-27", "BR-28")
TEMPORAL_SCAN = {"workflows", "histories", "events", "pages", "payloads", "findings", "artifactsScanned", "artifactFindings"}


def _history_coverage(records, workflows, runs):
    if type(records) is not list or len(records) != len(runs):
        raise Refused("temporal_history")
    by_workflow = {}
    for record in records:
        if type(record) is not dict or set(record) != {"row", "workflowId", "runId", "historyDigest"}:
            raise Refused("temporal_history")
        wid, digest = record["workflowId"], record["historyDigest"]
        if type(wid) is not str or wid not in workflows or wid in by_workflow or record["row"] != workflows[wid]["row"] \
                or record["runId"] != runs[wid] or type(digest) is not str or not DIGEST.fullmatch(digest):
            raise Refused("temporal_history")
        by_workflow[wid] = digest
    if len(set(by_workflow.values())) != len(runs):
        raise Refused("temporal_history")
    return by_workflow


def validate_temporal(value, run_id, candidate_sha, manifest=None, starts=None, control_scan=None):
    """Compare the staged receipt with control inputs retained independently of that receipt."""
    _bound(value, run_id, candidate_sha, {"version", "runId", "candidateSha", "namespace", "manifestDigest", "rows",
                                          "historyDigests", "scan", "scanCoverage", "verdict"})
    if value["namespace"] != run_id:
        raise Refused("temporal_namespace")  # one namespace per run (design §3.4)
    if manifest is None or starts is None or control_scan is None:
        raise Refused("temporal_control_evidence_missing")
    locked = temporal.validate_manifest(manifest, run_id, candidate_sha)
    runs = temporal.validate_starts(manifest, starts)
    if locked != value["manifestDigest"] or control_scan["manifestDigest"] != locked:
        raise Refused("temporal_manifest")
    scan = value["scan"]
    if type(scan) is not dict or set(scan) != TEMPORAL_SCAN or not all(type(scan[key]) is int and scan[key] >= 0 for key in scan):
        raise Refused("temporal_scan")
    if scan["histories"] != scan["workflows"] or scan["histories"] != len(runs) \
            or scan["artifactsScanned"] != len(TEN_FILES):
        raise Refused("temporal_scan")  # one history per manifest workflow, all ten files scanned
    rows = value["rows"]
    # F-10: every temporal row is present (a row not yet run is `blocked`, never absent), and the scan
    # covers at least one history per workflow row the manifest must hold (BR-02/07/10/27/28).
    if type(rows) is not dict or set(rows) != set(TEMPORAL_ROWS):
        raise Refused("temporal_rows")
    if scan["workflows"] < len(TEMPORAL_ROWS) - 1:
        raise Refused("temporal_scan")
    for entry in rows.values():
        _verdict(entry, TEMPORAL_ROW)
        for key in ("activityIds", "participants"):
            if type(entry[key]) is not list or not entry[key] or not all(type(item) is str and item for item in entry[key]):
                raise Refused("temporal_row_identity")
        for key in ("auditDigest", "readbackDigest"):
            if type(entry[key]) is not str or not DIGEST.fullmatch(entry[key]):
                raise Refused("temporal_row_digest")
    history = value["historyDigests"]
    workflows = temporal.manifest_workflows(manifest)
    if _history_coverage(history, workflows, runs) != _history_coverage(control_scan["historyDigests"], workflows, runs):
        raise Refused("temporal_history")
    if any(scan[key] != control_scan[key] for key in ("workflows", "histories", "events", "pages", "payloads", "findings")):
        raise Refused("temporal_scan")
    if value["scanCoverage"] != "all-ten-files" or value["verdict"] not in VERDICTS:
        raise Refused("temporal_verdict")
    # A finding anywhere fails BR-20; a receipt cannot carry findings beside a non-failing BR-20.
    if (scan["findings"] or scan["artifactFindings"]) and rows.get("BR-20", {}).get("verdict") != "fail":
        raise Refused("temporal_scan_finding_hidden")
    if rows["BR-20"]["verdict"] == "pass":
        raise Refused("br20_temporal_api_limits_unproven")
    # The run verdict follows the rows: pass only when every row passed, otherwise the worst row.
    verdicts = {entry["verdict"] for entry in rows.values()}
    expected = "fail" if "fail" in verdicts else "blocked" if "blocked" in verdicts else "pass"
    if value["verdict"] != expected:
        raise Refused("temporal_verdict")


class ResourceBlocked(Exception):
    pass


class ResourceRefused(Refused):
    def __init__(self, code, detail):
        super().__init__(code)
        self.detail = detail

    def __str__(self):
        return f"{self.code}: {self.detail}"


def _check_cap(subject, measured, cap, unit):
    if measured > cap:
        raise ResourceRefused("resources_cap_exceeded", f"{subject} measured={measured} {unit}, cap={cap} {unit}")


def _resource_number(value):
    return _number(value) and (type(value) is int or math.isfinite(value))


def _resource_interval(value):
    return (type(value) is list and len(value) == 2
            and all(map(_resource_number, value)) and value[0] <= value[1])


def validate_resources(value, run_id, candidate_sha, window, lifecycle, limits, marks, outages,
                       *, caps=None, monotonic_window_ms=None, receipt_metadata=None):
    """BR-24 (Owner D-6). `window` is control's measurement window, from before startup to after
    teardown. `lifecycle` maps every expected component to the intervals in which control expects it
    running. Samples must cover the whole window without a gap, every sample must list every expected
    component, a component expected running must be present with its identity and metrics, and the
    summary (peaks, limits, margins, marks, outages) must equal what the samples and control say.
    With an approved cap file, `caps` includes components and stageMaxMs, and control must supply
    independently verified receipt metadata."""
    keys = {"version", "runId", "candidateSha", "intervalS", "startedAt", "endedAt", "samples", "peaks", "limits",
            "margins", "marks", "down"}
    digest_keys = {"topologyDigest", "capSha256", "gate0ReportSha256"}
    metadata_keys = digest_keys | {"stageElapsedMs"}
    if caps is not None:
        keys |= metadata_keys
    _bound(value, run_id, candidate_sha, keys)
    if caps is not None:
        elapsed = value["stageElapsedMs"]
        if (any(type(value[key]) is not str or not DIGEST.fullmatch(value[key]) for key in digest_keys)
                or type(elapsed) is not dict or set(elapsed) != {"ingest", "rebuild"}
                or any(type(tick) is not int or tick < 0 for tick in elapsed.values())
                or {key: value[key] for key in metadata_keys} != receipt_metadata):
            raise Refused("resources_receipt_metadata")
        for stage, measured in elapsed.items():
            _check_cap(stage, measured, caps["stageMaxMs"][stage], "ms")
    samples = value["samples"]
    if type(samples) is not list or not samples or value["intervalS"] != sampler.INTERVAL_S:
        raise Refused("resources_samples")
    start, end = window
    previous_mono = None
    covered = []
    pending = {name: set(map(tuple, intervals)) for name, intervals in lifecycle.items()} if caps is not None else {}
    for item in samples:
        if type(item) is not dict or item.get("runId") != run_id or item.get("candidateSha") != candidate_sha:
            raise Refused("resources_other_run")
        if item.get("foreign"):
            raise Refused("resources_foreign_container")
        at = item.get("at")
        if not _resource_number(at) or not start - sampler.INTERVAL_S <= at <= end + sampler.INTERVAL_S:
            raise Refused("resources_outside_run_window")
        mono = item.get("mono")
        if not _number(mono) or mono == float("inf") or (previous_mono is not None and mono <= previous_mono):
            raise Refused("resources_clock")
        previous_mono = mono
        if set(item["containers"]) != set(lifecycle):
            raise Refused("resources_inventory")
        complete = "error" not in item
        for name, entry in item["containers"].items():
            active = [(begin, finish) for begin, finish in lifecycle[name] if complete and begin <= at <= finish]
            if entry.get("present"):
                if entry.get("project") != run_id or not re.fullmatch(r"[a-f0-9]{64}", str(entry.get("id"))):
                    raise Refused("resources_foreign_container")
                if entry.get("oomKilled"):
                    raise Refused("resources_oom")
            if active or any(metric in entry for metric in ("cpuPct", "memBytes", "memLimit")):
                if not (entry.get("present") and entry.get("running")
                        and _resource_number(entry.get("cpuPct"))
                        and all(type(entry.get(metric)) is int and entry[metric] >= 0
                                for metric in ("memBytes", "memLimit"))):
                    raise ResourceRefused("resources_component_missing", f"{name} at {at} s")
            if "memLimit" in entry and (name not in limits or entry["memLimit"] != limits[name]):
                raise Refused("resources_mem_limit")
            if caps is not None:
                pending[name].difference_update(active)
        if complete:
            covered.append(item)
    edge_tolerance = sampler.INTERVAL_S if caps is None else 0
    if not covered or covered[0]["at"] > start + edge_tolerance or covered[-1]["at"] < end - edge_tolerance:
        raise Refused("resources_window_coverage")
    if monotonic_window_ms is not None and (
            round(covered[0]["mono"] * 1000) > monotonic_window_ms[0]
            or round(covered[-1]["mono"] * 1000) < monotonic_window_ms[1]):
        raise Refused("resources_window_coverage")
    for before, after in zip(covered, covered[1:]):
        # Sampler writes monotonic seconds to millisecond precision.
        gap_ms = round((after["mono"] - before["mono"]) * 1000)
        if gap_ms > sampler.MAX_GAP_S * 1000:
            raise ResourceRefused("resources_gap", f"{gap_ms} ms between successful reads")
    peaks = sampler.summarize(samples)  # Validated partial reads still contribute to peaks.
    for name, intervals in pending.items():
        if intervals:
            raise ResourceRefused("resources_component_missing", f"{name} lifecycle interval {min(intervals)} s")
    for name, peak in peaks.items():
        budget = caps["components"][name] if caps is not None else {"memBytes": limits[name]}
        for metric, unit in (("memBytes", "bytes"), ("cpuPct", "%")):
            if metric in budget:
                _check_cap(f"{name}.{metric}", peak[metric], budget[metric], unit)
    margins = {name: limits[name] - peak["memBytes"] for name, peak in peaks.items() if name in limits}
    if (value["startedAt"], value["endedAt"]) != (samples[0]["at"], samples[-1]["at"]) or value["peaks"] != peaks \
            or value["limits"] != limits or value["margins"] != margins or value["marks"] != marks \
            or value["down"] != [list(item) for item in outages]:
        raise Refused("resources_summary")


def _approved_resource_cap(path, topology_digest, report_path):
    # Only reviewed trusted control can add a post-Gate-0 Owner approval to this registry.
    # The CLI accepts the cap path, never the approval registry or an assertion of approval.
    try:
        raw = path.read_bytes()
        cap = json.loads(raw)
        registry = gate0.DECISIONS.read_bytes()
        approvals = json.loads(registry)["br24CapApprovals"]
    except (OSError, ValueError, KeyError, TypeError):
        raise ResourceBlocked("resources_cap_or_owner_approval_missing") from None
    digest = hashlib.sha256(raw).hexdigest()
    approval = approvals.get(digest) if type(approvals) is dict else None
    if not (type(cap) is dict and cap.get("topologyDigest") == topology_digest
            and type(approval) is dict and approval.get("topologyDigest") == topology_digest
            and type(approval.get("gate0ReportSha256")) is str and DIGEST.fullmatch(approval["gate0ReportSha256"])):
        raise ResourceBlocked("resources_cap_owner_approval_unverified")
    try:
        decision = gate0.owner_decision(approval.get("ownerDecisionRef"), row="BR-24")
    except ValueError:
        raise ResourceBlocked("resources_cap_owner_approval_unverified") from None
    if decision["registry_sha256"] != hashlib.sha256(registry).hexdigest():
        raise ResourceBlocked("resources_cap_owner_approval_unverified")
    if report_path is None:
        raise ResourceBlocked("resources_gate0_report_missing")
    try:
        report_digest = hashlib.sha256(report_path.read_bytes()).hexdigest()
    except OSError:
        raise ResourceBlocked("resources_gate0_report_missing") from None
    if report_digest != approval.get("gate0ReportSha256"):
        raise ResourceBlocked("resources_gate0_report_digest_mismatch")
    components, stages = cap.get("components"), cap.get("stageMaxMs")
    if (type(components) is not dict or "recorder" not in components
            or any(type(budget) is not dict or set(budget) != {"cpuPct", "memBytes", "memLimit"}
                   or not _resource_number(budget["cpuPct"])
                   or any(type(budget[key]) is not int or budget[key] < 0 for key in ("memBytes", "memLimit"))
                   for budget in components.values())
            or type(stages) is not dict or set(stages) != {"ingest", "rebuild"}
            or any(type(limit) is not int or limit < 0 for limit in stages.values())):
        raise ResourceBlocked("resources_cap_thresholds_missing_or_invalid")
    return cap, digest, report_digest


def _resource_stage_elapsed(events, run_id, candidate_sha, monotonic_window_ms):
    expected = [(stage, event) for stage in ("ingest", "rebuild") for event in ("start", "end")]
    if type(events) is not list or len(events) != len(expected):
        raise Refused("resources_stage_events_missing_or_extra")
    previous, end = monotonic_window_ms
    elapsed = {}
    for event, (stage, edge) in zip(events, expected):
        _bound(event, run_id, candidate_sha, {"version", "runId", "candidateSha", "stage", "event", "monoMs"})
        tick = event["monoMs"]
        if (event["stage"], event["event"]) != (stage, edge) or type(tick) is not int \
                or not previous <= tick <= end:
            raise ResourceRefused("resources_stage_order_or_clock", f"expected {stage} {edge}")
        if edge == "end":
            elapsed[stage] = tick - previous
        previous = tick
    return elapsed


def check_resource_files(run_id, candidate_sha, sample_path, control_path, stage_path, cap_path, report_path=None):
    try:
        gate0.require_clean_checkout()
    except gate0.Blocked as error:
        raise ResourceBlocked(f"resources_checkout_unverified: {error}") from None
    control = read_json(control_path)
    _bound(control, run_id, candidate_sha, {"version", "runId", "candidateSha", "topologyDigest",
                                          "window", "monotonicWindowMs", "lifecycle", "marks", "down"})
    try:
        topology_digest = topology.repository_digest()
    except OSError:
        raise ResourceBlocked("resources_topology_unavailable") from None
    if control["topologyDigest"] != topology_digest:
        raise ResourceBlocked("resources_cap_owner_approval_unverified: topology digest mismatch")
    cap, digest, gate0_digest = _approved_resource_cap(cap_path, topology_digest, report_path)
    components = cap["components"]
    window, lifecycle = control["window"], control["lifecycle"]
    monotonic_window = control["monotonicWindowMs"]
    if (not _resource_interval(window) or window[0] == window[1]
            or not _resource_interval(monotonic_window) or monotonic_window[0] == monotonic_window[1]
            or not all(type(tick) is int for tick in monotonic_window)):
        raise Refused("resources_control_window")
    if type(lifecycle) is not dict or set(lifecycle) != set(components):
        raise Refused("resources_inventory")
    if any(type(intervals) is not list or not intervals or any(
            not _resource_interval(interval) or not window[0] <= interval[0] <= interval[1] <= window[1]
            for interval in intervals) for intervals in lifecycle.values()):
        raise Refused("resources_lifecycle")
    with sample_path.open() as stream:
        samples = [json.loads(line) for line in stream]
    limits = {name: budget["memLimit"] for name, budget in components.items()}
    marks, outages = control["marks"], control["down"]
    elapsed = _resource_stage_elapsed(read_json(stage_path), run_id, candidate_sha, monotonic_window)
    metadata = {"topologyDigest": topology_digest, "capSha256": digest, "gate0ReportSha256": gate0_digest,
                "stageElapsedMs": elapsed}
    receipt = {**sampler.build_resources(run_id, candidate_sha, samples, limits, marks, outages), **metadata}
    validate_resources(receipt, run_id, candidate_sha, window, lifecycle, limits, marks, outages,
                       caps=cap, monotonic_window_ms=monotonic_window, receipt_metadata=metadata)
    return receipt


def validate_v2(policy_path, *_):
    """Entry point for the v2 validator. Dormant until trusted policy selects a3-rev2."""
    if cops.select_contract(policy_path) != "a3-rev2":
        raise Refused("contract_v2_not_selected")
    raise Refused("contract_v2_validator_not_merged")  # S5/S8/S11 merge the row validators.


def read_json(path):
    return json.loads(Path(path).read_text())
