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
    if type(value) is not dict or set(value) != keys or value.get("version") != 1:
        raise Refused("control_file_shape")
    if value["runId"] != run_id or value["candidateSha"] != candidate_sha:
        raise Refused("control_file_other_run")


def validate_partition_probe(value, run_id, candidate_sha):
    _bound(value, run_id, candidate_sha, {"version", "runId", "candidateSha", "fixtures", "probeInterval", "detectors", "e5Ref"})
    if type(value["fixtures"]) is not list or not all(type(item) is int and item > 0 for item in value["fixtures"]):
        raise Refused("partition_probe_fixtures")
    if type(value["detectors"]) is not dict or set(value["detectors"]) != {"E1", "E2", "E3", "E4"}:
        raise Refused("partition_probe_detectors")
    if any(result not in ("pass", "fail", "blocked") for result in value["detectors"].values()):
        raise Refused("partition_probe_detectors")
    if not DIGEST.fullmatch(str(value["e5Ref"])):
        raise Refused("partition_probe_e5")


def validate_temporal(value, run_id, candidate_sha):
    _bound(value, run_id, candidate_sha, {"version", "runId", "candidateSha", "rows", "historyDigests", "scanCoverage", "verdict"})
    if type(value["rows"]) is not dict or not all(re.fullmatch(r"BR-\d{2}", row) for row in value["rows"]):
        raise Refused("temporal_rows")
    if type(value["historyDigests"]) is not list or not all(DIGEST.fullmatch(str(item)) for item in value["historyDigests"]):
        raise Refused("temporal_history")
    if value["scanCoverage"] != "all-ten-files" or value["verdict"] not in ("pass", "fail", "blocked"):
        raise Refused("temporal_verdict")


def validate_resources(value, run_id, candidate_sha, run_start, run_end, journal_down, outage_component="cognee"):
    """Bind every sample to this run and time window; gaps over 10 s only for a journaled outage."""
    keys = {"version", "runId", "candidateSha", "intervalS", "startedAt", "endedAt", "samples", "peaks", "limits",
            "margins", "marks", "down"}
    _bound(value, run_id, candidate_sha, keys)
    samples = value["samples"]
    if type(samples) is not list or not samples or value["intervalS"] != sampler.INTERVAL_S:
        raise Refused("resources_samples")
    previous = None
    for item in samples:
        if type(item) is not dict or item.get("runId") != run_id or item.get("candidateSha") != candidate_sha:
            raise Refused("resources_other_run")
        if not run_start <= item["at"] <= run_end:
            raise Refused("resources_outside_run_window")
        if previous is not None:
            if item["mono"] <= previous["mono"]:
                raise Refused("resources_clock")
            if item["at"] - previous["at"] > sampler.MAX_GAP_S:
                raise Refused("resources_gap")
        previous = item
        for name, entry in item["containers"].items():
            if entry.get("oomKilled"):
                raise Refused("resources_oom")
            if not entry.get("running"):
                # Only the controlled component may be down, and only inside a journaled interval.
                if name != outage_component or not any(start <= item["at"] <= end for start, end in journal_down):
                    raise Refused("resources_unjournaled_down")
    if value["startedAt"] != samples[0]["at"] or value["endedAt"] != samples[-1]["at"]:
        raise Refused("resources_window_summary")
    if value["down"] != [list(interval) for interval in journal_down]:
        raise Refused("resources_down_mismatch")


def validate_v2(policy_path, *_):
    """Entry point for the v2 validator. Dormant until trusted policy selects a3-rev2."""
    if cops.select_contract(policy_path) != "a3-rev2":
        raise Refused("contract_v2_not_selected")
    raise Refused("contract_v2_validator_not_merged")  # S5/S8/S11 merge the row validators.


def read_json(path):
    return json.loads(Path(path).read_text())
