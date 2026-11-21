"""Host-side, read-only resource sampler for the A3 revision 2 contract (BR-24, Owner D-6).

The control host samples every container of one run every 5 s, from before startup to after
export and teardown. It only reads (`docker ps`, `docker stats --no-stream`, `docker inspect`).

Targets come from the run itself, never from a caller list: the run ID is the Compose project, and
the sampler takes every container labelled `com.docker.compose.project=<run ID>`. Each container's
own labels and ID are read back and recorded, so a container of another run is listed as foreign
and never measured under this run's identity. A component that does not exist yet, or no longer exists, is recorded
as absent and sampling continues; a Docker read failure is recorded and never stops the loop.
Dormant under the legacy contract: the legacy driver keeps its own `stats.jsonl`.
"""

import json
import re
import subprocess
import sys
import time
from pathlib import Path

INTERVAL_S = 5
MAX_GAP_S = 10
PROJECT_LABEL = "com.docker.compose.project"
SERVICE_LABEL = "com.docker.compose.service"
UNITS = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3, "kB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3}


class SamplerError(Exception):
    pass


def docker_read(args, runner=subprocess.run):
    """Run one read-only Docker command. Anything that could change state is refused."""
    if not args or args[0] not in ("ps", "stats", "inspect") or (args[0] == "stats" and "--no-stream" not in args):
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


def inventory(run_id, read=docker_read):
    """Container IDs of this run only, from the run's own Compose project label."""
    output = read(["ps", "--all", "--no-trunc", "--filter", f"label={PROJECT_LABEL}={run_id}", "--format", "{{.ID}}"])
    return [line for line in output.split() if re.fullmatch(r"[a-f0-9]{12,64}", line)]


def sample(run_id, candidate_sha, components, read=docker_read, wall=time.time, clock=time.monotonic):
    """One sample. `components` names the services control expects for this run; each is recorded
    as present (with identity and metrics when running) or absent."""
    record = {**binding(run_id, candidate_sha), "at": round(wall(), 3), "mono": round(clock(), 3),
              "containers": {name: {"present": False} for name in components}}
    try:
        ids = inventory(run_id, read)
        stats = {}
        if ids:
            for line in read(["stats", "--no-stream", "--no-trunc", "--format", "{{json .}}", *ids]).splitlines():
                row = json.loads(line)
                stats[row["ID"]] = row
        for container_id in ids:
            try:
                info = json.loads(read(["inspect", "--format", "{{json .}}", container_id]))
            except SamplerError:
                continue  # removed between ps and inspect: stays absent
            labels = info.get("Config", {}).get("Labels") or {}
            name = labels.get(SERVICE_LABEL) or info.get("Name", "").lstrip("/")
            # Identity read back from the container itself, not from the caller.
            if labels.get(PROJECT_LABEL) != run_id or not info.get("Id", "").startswith(container_id[:12]):
                record.setdefault("foreign", []).append(container_id)  # never measured as this run
                continue
            state = info.get("State", {})
            entry = {"present": True, "id": info["Id"], "project": labels.get(PROJECT_LABEL),
                     "running": state.get("Running") is True, "oomKilled": state.get("OOMKilled") is True}
            row = stats.get(container_id) or stats.get(info["Id"][:12])
            if entry["running"] and row:
                used, limit = row["MemUsage"].split("/")
                entry.update(cpuPct=float(row["CPUPerc"].rstrip("%")), memBytes=memory_bytes(used), memLimit=memory_bytes(limit))
            record["containers"][name] = entry
    except subprocess.TimeoutExpired:
        record["error"] = "sampler_read_failed"
    except SamplerError as error:
        record["error"] = str(error)  # the daemon read failed: recorded, sampling continues
    return record


def summarize(samples):
    peaks = {}
    for item in samples:
        if "error" in item:
            continue  # partial reads do not contribute to coverage or peaks
        for name, entry in item["containers"].items():
            if "memBytes" in entry:
                peak = peaks.setdefault(name, {"memBytes": 0, "cpuPct": 0.0})
                peak["memBytes"] = max(peak["memBytes"], entry["memBytes"])
                peak["cpuPct"] = max(peak["cpuPct"], entry["cpuPct"])
    return peaks


def build_resources(run_id, candidate_sha, samples, limits, marks, down):
    """resources.json: coverage, intervals, peaks, limits, margins, resource marks and journaled outages."""
    head = binding(run_id, candidate_sha)
    if not samples:
        raise SamplerError("sampler_no_samples")
    peaks = summarize(samples)
    margins = {name: limits[name] - peak["memBytes"] for name, peak in peaks.items() if name in limits}
    return {"version": 1, **head, "intervalS": INTERVAL_S, "startedAt": samples[0]["at"], "endedAt": samples[-1]["at"],
            "samples": samples, "peaks": peaks, "limits": limits, "margins": margins, "marks": marks, "down": down}


def loop(run_id, candidate_sha, components, out, read=docker_read, sleep=time.sleep, ticks=None):
    """Sample until terminated (or for `ticks` samples in tests). No read error ends the loop."""
    count = 0
    while ticks is None or count < ticks:
        record = sample(run_id, candidate_sha, components, read)
        with Path(out).open("a") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\n")
        count += 1
        sleep(INTERVAL_S)


if __name__ == "__main__":
    # sampler.py run <run-id> <candidate-sha> <out.jsonl> <component>...  (loops until terminated)
    if sys.argv[1:2] != ["run"] or len(sys.argv) < 6:
        raise SystemExit("usage: sampler.py run <run-id> <candidate-sha> <out.jsonl> <component>...")
    loop(sys.argv[2], sys.argv[3], sys.argv[5:], sys.argv[4])
