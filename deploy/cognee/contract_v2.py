"""A3 revision 2 evidence contract: the ten-file set and closed schemas (design §2, §6.1).

Dormant under the legacy contract. `validate_v2` refuses unless trusted policy selected
`a3-rev2` before dispatch; the version is never inferred from which files are present.
"""

import importlib.util
import json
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


def validate_resources(value, run_id, candidate_sha, window, lifecycle, limits, marks, outages):
    """BR-24 (Owner D-6). `window` is control's measurement window, from before startup to after
    teardown. `lifecycle` maps every expected component to the intervals in which control expects it
    running. Samples must cover the whole window without a gap, every sample must list every expected
    component, a component expected running must be present with its identity and metrics, and the
    summary (peaks, limits, margins, marks, outages) must equal what the samples and control say."""
    keys = {"version", "runId", "candidateSha", "intervalS", "startedAt", "endedAt", "samples", "peaks", "limits",
            "margins", "marks", "down"}
    _bound(value, run_id, candidate_sha, keys)
    samples = value["samples"]
    if type(samples) is not list or not samples or value["intervalS"] != sampler.INTERVAL_S:
        raise Refused("resources_samples")
    start, end = window
    previous_mono = None
    covered = []
    for item in samples:
        if type(item) is not dict or item.get("runId") != run_id or item.get("candidateSha") != candidate_sha:
            raise Refused("resources_other_run")
        if item.get("foreign"):
            raise Refused("resources_foreign_container")
        if not start - sampler.INTERVAL_S <= item["at"] <= end + sampler.INTERVAL_S:
            raise Refused("resources_outside_run_window")
        mono = item.get("mono")
        if not _number(mono) or mono == float("inf") or (previous_mono is not None and mono <= previous_mono):
            raise Refused("resources_clock")
        previous_mono = mono
        if "error" in item:
            continue  # a failed read is not coverage
        if set(item["containers"]) != set(lifecycle):
            raise Refused("resources_inventory")
        for name, entry in item["containers"].items():
            expected = any(begin <= item["at"] <= finish for begin, finish in lifecycle[name])
            if entry.get("present"):
                if entry.get("project") != run_id or not re.fullmatch(r"[a-f0-9]{64}", str(entry.get("id"))):
                    raise Refused("resources_foreign_container")
                if entry.get("oomKilled"):
                    raise Refused("resources_oom")
            if expected:
                if not (entry.get("present") and entry.get("running")
                        and all(_number(entry.get(metric)) for metric in ("cpuPct", "memBytes", "memLimit"))):
                    raise Refused("resources_component_missing")
            if "memLimit" in entry and (name not in limits or entry["memLimit"] != limits[name]):
                raise Refused("resources_mem_limit")
        covered.append(item)
    if not covered or covered[0]["at"] > start + sampler.INTERVAL_S or covered[-1]["at"] < end - sampler.INTERVAL_S:
        raise Refused("resources_window_coverage")
    for before, after in zip(covered, covered[1:]):
        if after["mono"] - before["mono"] > sampler.MAX_GAP_S:
            raise Refused("resources_gap")
    peaks = sampler.summarize(covered)
    margins = {name: limits[name] - peak["memBytes"] for name, peak in peaks.items() if name in limits}
    if (value["startedAt"], value["endedAt"]) != (samples[0]["at"], samples[-1]["at"]) or value["peaks"] != peaks \
            or value["limits"] != limits or value["margins"] != margins or value["marks"] != marks \
            or value["down"] != [list(item) for item in outages]:
        raise Refused("resources_summary")


def validate_v2(policy_path, *_):
    """Entry point for the v2 validator. Dormant until trusted policy selects a3-rev2."""
    if cops.select_contract(policy_path) != "a3-rev2":
        raise Refused("contract_v2_not_selected")
    raise Refused("contract_v2_validator_not_merged")  # S5/S8/S11 merge the row validators.


def read_json(path):
    return json.loads(Path(path).read_text())
