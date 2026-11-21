"""Host-side, read-only resource sampler for the A3 revision 2 contract (BR-24, Owner D-6).

The control host samples every container of one run every 5 s, from before startup to after
export and teardown. It only reads (`docker stats --no-stream`, `docker inspect`). Each sample
is bound to the run ID, the candidate SHA and a wall/monotonic timestamp, so the validator can
reject data from another run. Dormant under the legacy contract: the legacy driver keeps its
own `stats.jsonl`.
"""

import json
import re
import subprocess
import sys
import time
from pathlib import Path

INTERVAL_S = 5
MAX_GAP_S = 10
UNITS = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3, "kB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3}


class SamplerError(Exception):
    pass


def docker_read(args, runner=subprocess.run):
    """Run one read-only Docker command. Anything that could change state is refused."""
    if not args or args[0] not in ("stats", "inspect") or (args[0] == "stats" and "--no-stream" not in args):
        raise SamplerError("sampler_command_not_read_only")
    result = runner(["docker", *args], capture_output=True, text=True, timeout=4, check=False)
    if result.returncode != 0:
        raise SamplerError("sampler_read_failed")
    return result.stdout


def memory_bytes(text):
    match = re.fullmatch(r"\s*([0-9.]+)\s*([KMG]i?B|B|kB)\s*", text)
    if not match or match[2] not in UNITS:
        raise SamplerError("sampler_unparsed_memory")
    return int(float(match[1]) * UNITS[match[2]])


def binding(run_id, candidate_sha):
    if not re.fullmatch(r"brain-real-\d+-\d+", run_id) or not re.fullmatch(r"[a-f0-9]{40}", candidate_sha):
        raise SamplerError("sampler_invalid_binding")
    return {"runId": run_id, "candidateSha": candidate_sha}


def sample(run_id, candidate_sha, containers, read=docker_read, wall=time.time, clock=time.monotonic):
    """One sample of every named container. A container that is not running is recorded as down."""
    record = {**binding(run_id, candidate_sha), "at": round(wall(), 3), "mono": round(clock(), 3), "containers": {}}
    stats = {}
    for line in read(["stats", "--no-stream", "--no-trunc", "--format", "{{json .}}", *containers]).splitlines():
        row = json.loads(line)
        stats[row["Name"]] = row
    for name in containers:
        state = json.loads(read(["inspect", "--format", "{{json .State}}", name]))
        entry = {"running": state.get("Running") is True, "oomKilled": state.get("OOMKilled") is True}
        if entry["running"] and name in stats:
            used, limit = stats[name]["MemUsage"].split("/")
            entry.update(cpuPct=float(stats[name]["CPUPerc"].rstrip("%")), memBytes=memory_bytes(used), memLimit=memory_bytes(limit))
        record["containers"][name] = entry
    return record


def build_resources(run_id, candidate_sha, samples, limits, marks, down):
    """resources.json: coverage, intervals, peaks, limits, margins, resource marks and journaled outages."""
    head = binding(run_id, candidate_sha)
    if not samples:
        raise SamplerError("sampler_no_samples")
    peaks = {}
    for item in samples:
        for name, entry in item["containers"].items():
            if "memBytes" in entry:
                peak = peaks.setdefault(name, {"memBytes": 0, "cpuPct": 0.0})
                peak["memBytes"] = max(peak["memBytes"], entry["memBytes"])
                peak["cpuPct"] = max(peak["cpuPct"], entry["cpuPct"])
    margins = {name: limits[name] - peak["memBytes"] for name, peak in peaks.items() if name in limits}
    return {"version": 1, **head, "intervalS": INTERVAL_S, "startedAt": samples[0]["at"], "endedAt": samples[-1]["at"],
            "samples": samples, "peaks": peaks, "limits": limits, "margins": margins, "marks": marks, "down": down}


if __name__ == "__main__":
    # sampler.py run <run-id> <candidate-sha> <out.jsonl> <container>...  (loops until terminated)
    if sys.argv[1:2] != ["run"] or len(sys.argv) < 6:
        raise SystemExit("usage: sampler.py run <run-id> <candidate-sha> <out.jsonl> <container>...")
    run_id, candidate, out, names = sys.argv[2], sys.argv[3], Path(sys.argv[4]), sys.argv[5:]
    while True:
        with out.open("a") as stream:
            stream.write(json.dumps(sample(run_id, candidate, names), sort_keys=True) + "\n")
        time.sleep(INTERVAL_S)
