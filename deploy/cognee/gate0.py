"""Run the Owner's Gate 0 observation locally on the Mac mini."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from decimal import Decimal
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import signal
import stat
import subprocess
import sys
from threading import Event
from time import monotonic
from uuid import uuid4

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PROJECT = "gogo-brain"
PROJECT_LABEL = "com.docker.compose.project"
RUN_LABEL = "vn.gogo.gate0.run-id"
MODEL_VOLUME = PROJECT + "_models"
CONTEXT = "colima"
DOCKER = ["docker", "--context", CONTEXT]
GUEST = ["colima", "ssh", "--", "sudo", "-n", "sh", "-c"]
COMPOSE = DOCKER + ["compose", "-p", PROJECT, "--env-file", "/dev/null",
                    "-f", str(HERE / "compose.yml")]
MiB = 1024**2
GiB = 1024**3
# Owner 2026-11-21: Cognee RAM cap 3 -> 6 GiB (compose.yml); CPU 2 and disk 10 GiB unchanged.
COGNEE_MEMORY = 6 * GiB
DEFAULT_BASELINE_WORKERS = 2
STOP = Event()


class Blocked(Exception):
    """Contains only an operator-safe rule and reason."""


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run(args, label, *, timeout=4, data=None, binary=False, workload=False, env=None):
    if workload and STOP.is_set():
        raise Blocked("Observation interrupted")
    try:
        with subprocess.Popen(args, cwd=ROOT, stdin=subprocess.PIPE if data is not None
                              else subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, start_new_session=True, env=env) as process:
            deadline = monotonic() + timeout
            try:
                while True:
                    if (workload and STOP.is_set()) or monotonic() >= deadline:
                        raise subprocess.TimeoutExpired(args, timeout)
                    try:
                        out, _ = process.communicate(data, timeout=min(.2, deadline - monotonic()))
                        break
                    except subprocess.TimeoutExpired:
                        # communicate retains its input buffer after a polling timeout.
                        data = None
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate()
                raise Blocked(label + ": timed out or interrupted") from None
            if process.returncode:
                if process.returncode == 7 and re.fullmatch(rb"(?:\d+\n)*S-7 \d+\n", out):
                    elapsed = out.splitlines()[-1].split()[1].decode()
                    raise Blocked(f"S-7 Cognee request exceeded its deadline ({elapsed} ms)")
                raise Blocked(label + ": command failed")
    except OSError:
        raise Blocked(label + ": command unavailable") from None
    return out if binary else out.decode()


def save(path, value):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value, indent=2) + "\n")
    temp.replace(path)


def load(path):
    return json.loads(path.read_text())


def host_check(expected):
    if sys.platform != "darwin":
        raise Blocked("S-9 Gate 0 must run on the Owner's Mac mini")
    host = run(["hostname", "-s"], "S-9 host identity").strip()
    model = run(["sysctl", "-n", "hw.model"], "S-9 host model").strip()
    if host != expected or not model.startswith("Macmini"):
        raise Blocked("S-9 host does not match the expected Mac mini")
    return host


def workers():
    # Read executable names only. Runner command lines can contain credentials.
    processes = run(["ps", "-axo", "comm="], "S-1/S-2 runner process check")
    return sum(Path(line.strip()).name == "Runner.Worker" for line in processes.splitlines())


def runner_rule(count, phase, initial, baseline_workers=DEFAULT_BASELINE_WORKERS):
    if phase == "a":
        if count != baseline_workers:
            expected = "two" if baseline_workers == DEFAULT_BASELINE_WORKERS else str(baseline_workers)
            raise Blocked(f"Baseline requires {expected} ordinary CI workers throughout; observed {count}")
    elif count:
        rule = "S-1" if initial else "S-2"
        raise Blocked(f"{rule} CI has priority: observed {count} Runner.Worker process(es)")


def docker_ready():
    run(["colima", "status"], "S-9 Colima is not running")
    endpoint = run(["docker", "context", "inspect", CONTEXT, "--format",
                    "{{.Endpoints.docker.Host}}"], "S-9 Colima Docker context").strip()
    if not endpoint.startswith("unix://") or not endpoint.endswith("/.colima/default/docker.sock"):
        raise Blocked("S-9 Docker context does not point at the local default Colima socket")
    root = run(DOCKER + ["info", "--format", "{{.DockerRootDir}} {{.OSType}} {{.CgroupVersion}}"],
               "S-9 Colima Docker daemon").strip()
    if root != "/var/lib/docker linux 2":
        raise Blocked("S-9 expected Linux Colima with /var/lib/docker and cgroup v2")


def project_resources(kind, run_id=None):
    listing = {"container": ["ps", "-aq", "--no-trunc"],
               "network": ["network", "ls", "-q", "--no-trunc"],
               "volume": ["volume", "ls", "-q"]}
    args = listing[kind] + ["--filter", f"label={PROJECT_LABEL}={PROJECT}"]
    if run_id is not None:
        args += ["--filter", f"label={RUN_LABEL}={run_id}"]
    return run(DOCKER + args, f"S-9 project {kind} inventory").split()


def no_project():
    if any(resource != MODEL_VOLUME for kind in ("container", "network", "volume")
           for resource in project_resources(kind)):
        raise Blocked("gogo-brain is already present; resolve ownership before Gate 0")


def image_pin(path, pattern):
    match = re.search(pattern, path.read_text(), re.MULTILINE)
    if not match:
        raise Blocked("Image pin missing from repository")
    return match[1]


def pins():
    return {
        "cognee": image_pin(HERE / "compose.yml", r"^    image: (\S+@sha256:[a-f0-9]{64})$"),
        # Use the existing pinned Node 22.22.2 Alpine runtime; no JS build or install.
        "node": image_pin(ROOT / "test/reasoning/images.test.ts", r"NODE_BASE=(node:\S+@sha256:[a-f0-9]{64})'"),
        "postgres": image_pin(ROOT / "test/integration/pg-fixture.ts", r"PGVECTOR_IMAGE = '(\S+@sha256:[a-f0-9]{64})'"),
        "temporal": image_pin(ROOT / "src/temporal/topology.ts", r"TEMPORAL_SERVER_IMAGE = '(\S+@sha256:[a-f0-9]{64})'"),
        "temporal-schema": image_pin(ROOT / "src/temporal/topology.ts", r"TEMPORAL_SCHEMA_IMAGE = '(\S+@sha256:[a-f0-9]{64})'"),
    }


def image_sizes(images):
    mounts = {"cognee": {"/cognee-storage", "/models"}, "postgres": {"/var/lib/postgresql/data"}}
    sizes = {}
    for name, ref in images.items():
        output = run(DOCKER + ["image", "inspect", "--format",
                               "{{.Os}}/{{.Architecture}} {{.Size}} {{json .Config.Volumes}}", ref],
                     f"Missing locally pinned {name} image")
        platform, size, volumes = output.split(maxsplit=2)
        if platform != "linux/arm64" or int(size) <= 0:
            raise Blocked(f"Pinned {name} image is not a local Linux arm64 image")
        if set(json.loads(volumes) or {}) - mounts.get(name, set()):
            raise Blocked(f"Pinned {name} image would create an unlabelled anonymous volume")
        sizes[name] = int(size)
    return sizes


def model_cache():
    mount = run(DOCKER + ["volume", "inspect", "--format", "{{.Mountpoint}}", MODEL_VOLUME],
                "Model cache volume missing").strip()
    if mount != "/var/lib/docker/volumes/gogo-brain_models/_data":
        raise Blocked("Unexpected model cache mountpoint")
    models = run(GUEST + [
        "find -L /var/lib/docker/volumes/gogo-brain_models/_data -type f -size +0c -print"
    ], "Cannot inspect local model cache")
    for model, pattern in {
        "GLiNER": r"(?im)^.*gliner[^\n]*/[^\n]*(?:\.safetensors|pytorch_model\.bin)$",
        "fastembed bge-small-en-v1.5": r"(?im)^.*bge-small-en-v1[._-]5[^\n]*/[^\n]*\.onnx$",
    }.items():
        if not re.search(pattern, models):
            raise Blocked(f"Local {model} model weights missing")

    # FastEmbed uses the BAAI tokenizer separately from the Qdrant ONNX weights.
    revision = "5c38ec7c405ec4b44b94cc5a9bb96e735b38267a"
    tokenizer = "BAAI/bge-small-en-v1.5 tokenizer"
    cache = f"{mount}/hub/models--BAAI--bge-small-en-v1.5"
    files = set(models.splitlines())
    for path in (f"snapshots/{revision}/tokenizer.json",
                 f"snapshots/{revision}/tokenizer_config.json", "refs/main"):
        if f"{cache}/{path}" not in files:
            raise Blocked(f"Local {tokenizer} missing {path}")
    ref = run(GUEST + [f"cat {cache}/refs/main"], f"Cannot read local {tokenizer} refs/main")
    if ref != revision:
        raise Blocked(f"Local {tokenizer} refs/main must point to {revision}")
    return int(run(GUEST + [f"du -sk {mount}"], "Model cache disk usage").split()[0]) * 1024


def swap_bytes(raw):
    value, unit = re.search(r"\bused\s*=\s*([\d.]+)([KMGT])", raw).groups()
    return round(float(value) * 1024 ** ("KMGT".index(unit) + 1))


def disk_writes():
    # macOS iostat -d combines reads and writes. IOKit keeps a separate write counter.
    devices = plistlib.loads(run(
        ["ioreg", "-a", "-r", "-d", "1", "-c", "IOBlockStorageDriver"], "Host write counters", binary=True))
    counters = {str(item["IORegistryEntryID"]): item["Statistics"]["Bytes (Write)"]
                for item in devices if "Bytes (Write)" in item.get("Statistics", {})}
    if not counters or not all(isinstance(count, int) for count in counters.values()):
        raise Blocked("No usable host write counters")
    return counters


def resource_name(kind, run_id):
    return f"{PROJECT}_{kind}_{run_id}"


def footprint(image_size, models_size, run_id):
    ids = run(DOCKER + ["ps", "-aq", "--no-trunc", "--filter", f"label={PROJECT_LABEL}={PROJECT}",
                       "--filter", f"label={RUN_LABEL}={run_id}",
                       "--filter", "label=com.docker.compose.service=cognee"], "S-8 Cognee inventory").split()
    if not ids:
        return {}
    if len(ids) != 1 or not re.fullmatch(r"[a-f0-9]{64}", ids[0]):
        raise Blocked("Expected one full Cognee container ID")
    network_name = resource_name("net", run_id)
    output = run(DOCKER + ["inspect", "--size", "--format",
                          "{{.State.Status}} {{.State.OOMKilled}} {{.State.Pid}} {{.SizeRw}} {{.LogPath}} "
                          "{{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} "
                          "{{len .HostConfig.PortBindings}} {{len .NetworkSettings.Networks}} "
                          '{{if index .NetworkSettings.Networks "' + network_name + '"}}internal{{end}}',
                          ids[0]], "S-8 Cognee state").split()
    status, oom = output[:2]
    if oom == "true":
        raise Blocked("S-8 Cognee container was OOM-killed")
    if status in ("exited", "dead"):
        raise Blocked("Cognee container exited")
    if status != "running":
        return {}
    pid, writable, logs, cpu, memory, swap, ports, networks, network = output[2:]
    if (cpu, memory, swap, ports, networks, network) != (
            "2000000000", str(COGNEE_MEMORY), str(COGNEE_MEMORY), "0", "1", "internal"):
        raise Blocked("Cognee runtime limits or network attachments differ from the approved Compose service")
    if run(DOCKER + ["network", "inspect", "--format", "{{.Internal}}", network_name],
           "Cognee internal network check").strip() != "true":
        raise Blocked("Cognee network is not internal")
    if not pid.isdigit() or not writable.isdigit() or not re.fullmatch(r"/var/lib/docker/containers/[0-9a-f]+/[0-9a-f]+-json.log", logs):
        raise Blocked("Cognee container metrics unavailable")
    raw = run(GUEST + [
        f'cg=$(cut -d: -f3 /proc/{pid}/cgroup) && '
        'awk \'$1=="anon" {print $2}\' "/sys/fs/cgroup$cg/memory.stat" && '
        f'du -sk /var/lib/docker/volumes/{resource_name("data", run_id)}/_data && '
        f'du -sk {logs}*'
    ], "Cognee cgroup RSS and disk footprint")
    lines = raw.splitlines()
    return {
        "cognee_id": ids[0],
        "cognee_rss_bytes": int(lines[0]),
        "cognee_disk_bytes": image_size + models_size + int(writable) + sum(
            int(line.split()[0]) * 1024 for line in lines[1:]),
    }


def limits(sample, baseline_swap):
    if sample["host_disk_free_bytes"] < 40 * GiB or sample["guest_disk_free_bytes"] < 8 * GiB:
        raise Blocked("S-3 disk free below minimum: "
                      f"host {sample['host_disk_free_bytes'] / GiB:.2f} GiB (min 40), "
                      f"Colima {sample['guest_disk_free_bytes'] / GiB:.2f} GiB (min 8)")
    swap = sample["swap_bytes"]
    if swap > 512 * MiB or swap - baseline_swap > 256 * MiB:
        raise Blocked(f"S-4 swap used {swap / MiB:.2f} MiB (max 512), "
                      f"run growth {(swap - baseline_swap) / MiB:+.2f} MiB (max +256)")
    if sample["host_mem_free_pct"] < 25:
        raise Blocked(f"S-5 host memory free {sample['host_mem_free_pct']}% (min 25%)")
    psi = sample["guest_mem_psi_avg60"]
    if psi > 10:
        raise Blocked(f"S-6 guest memory PSI some avg60 {psi} (max 10)")
    if sample.get("cognee_disk_bytes", 0) > 10 * GiB:
        raise Blocked("Disk cap: Cognee image, volumes, writable layer and logs exceed 10 GiB")


def iostat_totals(raw):
    devices, headings, totals = (line.split() for line in raw.strip().splitlines())
    if (not devices or len(set(devices)) != len(devices)
            or headings != ["KB/t", "xfrs", "MB"] * len(devices)
            or len(totals) != len(headings)):
        raise Blocked("S-9 unexpected iostat disk counters")
    return {device: (int(totals[3 * index + 1]), Decimal(totals[3 * index + 2]))
            for index, device in enumerate(devices)}


def disk_interval(previous, current):
    if previous.keys() != current.keys():
        raise Blocked("S-9 iostat disk inventory changed")
    result = {}
    for device, (transfers, megabytes) in current.items():
        old_transfers, old_megabytes = previous[device]
        if transfers < old_transfers or megabytes < old_megabytes:
            raise Blocked("S-9 iostat disk counters reset")
        result[device] = {"transfers": transfers - old_transfers, "mb": float(megabytes - old_megabytes)}
    return result


def cognee_cpu(stats, container):
    for line in stats.splitlines():
        fields = line.split()
        if fields and fields[0] == container:
            return float(fields[1].removesuffix("%"))
    return None


def snapshot(pool, sample, phase, initial, baseline_swap=None, budget=None, *,
             require_cognee=False, disk_counters=None, baseline_workers=DEFAULT_BASELINE_WORKERS):
    commands = {
        "vm_stat": ["vm_stat"],
        "memory_pressure": ["memory_pressure", "-Q"],
        "swap": ["sysctl", "vm.swapusage"],
        "docker_stats": DOCKER + ["stats", "--no-stream", "--no-trunc", "--format",
                                  "{{.ID}} {{.CPUPerc}} {{.MemUsage}} {{.MemPerc}} {{.BlockIO}} {{.PIDs}}"],
        "guest": GUEST + ["free -m && df -Pk /var/lib/docker | tail -n 1 && cat /proc/pressure/memory"],
        "host_ps": ["ps", "-axo", "rss=,pcpu=,comm="],
        "host_df": ["df", "-Pk", "/System/Volumes/Data"],
    }
    if disk_counters is not None:
        commands["iostat"] = ["iostat", "-d", "-I", "-c", "1"]
    future = {key: pool.submit(run, cmd, "S-9 sample " + key) for key, cmd in commands.items()}
    sample["utc"] = utc()
    counts = pool.submit(disk_writes)
    cognee = pool.submit(footprint, *budget) if budget else None
    for key, task in future.items():
        sample[key] = task.result()
    # Persist aggregate host values only, no runner arguments or process names.
    processes = [line.split(maxsplit=2) for line in sample.pop("host_ps").splitlines()]
    sample["host_rss_bytes"] = sum(int(row[0]) for row in processes) * 1024
    sample["host_cpu_pct"] = round(sum(float(row[1]) for row in processes), 2)
    sample["runner_workers"] = sum(Path(row[2]).name == "Runner.Worker" for row in processes)
    sample["host_write_counters"] = counts.result()
    sample["swap_bytes"] = swap_bytes(sample["swap"])
    sample["host_disk_free_bytes"] = int(sample["host_df"].splitlines()[1].split()[3]) * 1024
    pressure = re.search(r"System-wide memory free percentage:\s*(\d+)%", sample["memory_pressure"])
    sample["host_mem_free_pct"] = int(pressure[1])
    disk = next((line for line in sample["guest"].splitlines() if re.search(r"\s\d+%\s", line)), None)
    if disk is None:
        raise Blocked("S-9 missing Colima disk free measurement")
    sample["guest_disk_free_bytes"] = int(disk.split()[3]) * 1024
    sample["guest_mem_psi_avg60"] = float(re.search(r"^some .*?\bavg60=([\d.]+)", sample["guest"], re.M)[1])
    runner_rule(sample["runner_workers"], phase, initial, baseline_workers)
    limits(sample, sample["swap_bytes"] if baseline_swap is None else baseline_swap)
    if cognee:
        details = cognee.result()
        if not details and require_cognee:
            raise Blocked("Cognee container is missing or stopped after readiness")
        sample.update(details)
        container = sample.pop("cognee_id", None)
        if container:
            cpu = cognee_cpu(sample["docker_stats"], container)
            if cpu is not None:
                sample["cognee_cpu_pct"] = cpu
            elif require_cognee:
                raise Blocked("S-9 running Cognee container is missing from Docker stats")
        limits(sample, sample["swap_bytes"] if baseline_swap is None else baseline_swap)
    if disk_counters is not None:
        current = iostat_totals(sample.pop("iostat"))
        sample["iostat"] = disk_interval(disk_counters, current) if disk_counters else None
        disk_counters.update(current)


def phase_e_config(images):
    # Same pins, database plugin, schema versions and service limits as the integration fixture.
    database = "postgres"
    password = "gate0-fixture"  # Disposable, internal-network database only.
    stores = {}
    migrations = []
    for key, schema in (("primary", "temporal"), ("visibility", "visibility")):
        name = "gate0_" + key
        stores[key] = {"sql": {"pluginName": "postgres12", "databaseName": name,
                              "connectAddr": "postgres:5432", "connectProtocol": "tcp",
                              "user": database, "password": password, "maxConns": 4, "maxIdleConns": 2}}
        migrations.append(f"temporal-sql-tool --ep postgres -p 5432 -u postgres --pw {password} "
                          f"--plugin postgres12 --db {name}")
    config = {
        "log": {"level": "warn"},
        "persistence": {"defaultStore": "primary", "visibilityStore": "visibility",
                        "numHistoryShards": 1, "datastores": stores},
        "global": {"membership": {"broadcastAddress": "127.0.0.1", "maxJoinDuration": "30s"}},
        "services": {key: {"rpc": {"grpcPort": port, "membershipPort": port - 300, "bindOnIP": "0.0.0.0"}}
                     for key, port in (("frontend", 7233), ("history", 7234), ("matching", 7235), ("worker", 7239))},
        "clusterMetadata": {"enableGlobalNamespace": False, "failoverVersionIncrement": 10,
                            "masterClusterName": "active", "currentClusterName": "active",
                            "clusterInformation": {"active": {"enabled": True, "initialFailoverVersion": 1,
                                                              "rpcName": "frontend", "rpcAddress": "127.0.0.1:7233"}}},
        "dcRedirectionPolicy": {"policy": "noop"},
        "publicClient": {"hostPort": "127.0.0.1:7233"},
        "dynamicConfigClient": {"filepath": "/etc/temporal/config/gate0-dynamic.yaml", "pollInterval": "30s"},
    }
    setup = []
    for command, schema in zip(migrations, ("temporal", "visibility")):
        setup += [command + " create-database", command + " setup-schema -v 0.0",
                  command + f" update-schema -d /etc/temporal/schema/postgresql/v12/{schema}/versioned"]
    unit = {"pull_policy": "never", "restart": "no", "networks": ["brain-net"],
            "cpus": 1, "mem_limit": "1g", "memswap_limit": "1g"}
    return {
        "services": {
            "postgres": {**unit, "image": images["postgres"],
                         "volumes": ["pgdata:/var/lib/postgresql/data"],
                         "environment": {"POSTGRES_PASSWORD": password},
                         "healthcheck": {"test": ["CMD", "pg_isready", "-h", "127.0.0.1", "-U", database],
                                         "interval": "2s", "timeout": "2s", "retries": 30}},
            "temporal-schema": {**unit, "image": images["temporal-schema"], "entrypoint": ["/bin/sh", "-ec"],
                                "command": ["\n".join(setup)],
                                "depends_on": {"postgres": {"condition": "service_healthy"}}},
            "temporal": {**unit, "image": images["temporal"], "entrypoint": ["temporal-server"],
                         "command": ["--root", "/etc/temporal", "--env", "gate0", "start"],
                         "environment": {"GOMEMLIMIT": "750MiB", "GOMAXPROCS": "1"},
                         "configs": [{"source": "temporal", "target": "/etc/temporal/config/gate0.yaml"},
                                     {"source": "dynamic", "target": "/etc/temporal/config/gate0-dynamic.yaml"}],
                         "depends_on": {"temporal-schema": {"condition": "service_completed_successfully"}}},
        },
        "configs": {
            "temporal": {"content": json.dumps(config)},
            "dynamic": {"content": "{}"},
        },
    }


def compose_config(run_id, extra=None):
    config = extra if extra is not None else {"services": {}}
    labels = {RUN_LABEL: run_id}
    config["services"]["cognee"] = {}
    for service in config["services"].values():
        service["labels"] = labels
    config["networks"] = {"brain-net": {"name": resource_name("net", run_id), "labels": labels}}
    config["volumes"] = {"data": {"name": resource_name("data", run_id), "labels": labels}}
    if extra is not None:
        config["volumes"]["pgdata"] = {"name": resource_name("pgdata", run_id), "labels": labels}
    return json.dumps(config).encode()


def remove_owned(kind, resource, run_id):
    if kind == "volume":
        # Docker removes volumes by name. Run-specific names are never reused.
        if resource not in {resource_name("data", run_id), resource_name("pgdata", run_id)}:
            return
    elif not re.fullmatch(r"[a-f0-9]{64}", resource):
        raise Blocked(f"S-9 expected a full {kind} ID for cleanup")
    template = "{{json .Config.Labels}}" if kind == "container" else "{{json .Labels}}"
    labels = json.loads(run(DOCKER + [kind, "inspect", "--format", template, resource],
                            f"Cannot verify Gate 0 {kind} ownership"))
    if isinstance(labels, dict) and labels.get(PROJECT_LABEL) == PROJECT and labels.get(RUN_LABEL) == run_id:
        flags = ["--force"] if kind == "container" else []
        run(DOCKER + [kind, "rm", *flags, resource], f"Scoped {kind} cleanup failed", timeout=15)


def ownership_id(directory):
    marker = directory / "owns-project"
    try:
        run_id = load(marker).get("id")
    except FileNotFoundError:
        return None
    except (ValueError, AttributeError):
        run_id = None
    if not isinstance(run_id, str) or not re.fullmatch(r"[a-f0-9]{32}", run_id):
        raise Blocked("Missing valid run ownership ID; scoped cleanup needs attention")
    return run_id


def cleanup(run_id):
    docker_ready()
    kinds = ("container", "network", "volume")
    for kind in kinds:
        try:
            resources = project_resources(kind, run_id)
        except Blocked:
            continue
        for resource in resources:
            try:
                remove_owned(kind, resource, run_id)
            except (Blocked, ValueError):
                # An auto-removed client may disappear before inspect or rm.
                # The final label inventory determines whether cleanup succeeded.
                continue

    pending = []
    for kind in kinds:
        try:
            remaining = project_resources(kind, run_id)
        except Blocked:
            pending.append(f"{kind} inventory unavailable")
            continue
        if kind == "volume":
            remaining = [resource for resource in remaining if resource != MODEL_VOLUME]
        if remaining:
            pending.append(f"{kind} remaining: {', '.join(remaining)}")
    if pending:
        raise Blocked("Scoped cleanup incomplete: " + "; ".join(pending))
    print("Scoped cleanup verified: no run-labelled containers, networks or non-cache volumes remain")


def private_path(directory, run_id):
    root = (Path.home() / ".local/state/gogo-brain-gate0").resolve()
    path = root / run_id
    evidence = directory.resolve().parent
    if path.is_relative_to(evidence) or evidence.is_relative_to(path):
        raise Blocked("Principal directory must be outside the evidence tree")
    return path


def check_private(path, mode, kind):
    info = path.lstat()
    if info.st_uid != os.getuid() or not kind(info.st_mode) or stat.S_IMODE(info.st_mode) != mode:
        raise Blocked(f"Gate 0 principal storage must be owned by the operator with mode {mode:04o}")


def clear_principal(directory, run_id):
    private = private_path(directory, run_id)
    try:
        check_private(private, 0o700, stat.S_ISDIR)
    except FileNotFoundError:
        return
    (private / "principal.json").unlink(missing_ok=True)
    private.rmdir()


def teardown(directory):
    run_id = ownership_id(directory)
    if run_id is None:
        return False
    try:
        cleanup(run_id)
    finally:
        clear_principal(directory, run_id)
    # Retain the marker if either action fails, so cleanup can be retried.
    (directory / "owns-project").unlink()
    return True


def client(images, run_id, operation, config=None, timeout=15, private=None):
    args = DOCKER + ["run", "--rm", "-i", "--pull=never",
                    "--label", f"{PROJECT_LABEL}={PROJECT}", "--label", f"{RUN_LABEL}={run_id}",
                    "--label", "com.docker.compose.service=gate0-client",
                    "--network", resource_name("net", run_id), "--read-only", "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges", "--cpus", "0.25",
                    "--memory", "128m", "--memory-swap", "128m", "--log-driver", "none",
                    "--mount", f"type=bind,src={ROOT / 'tools/gate0-cognee.ts'},dst=/gate0.mts,readonly",
                    "--mount", f"type=bind,src={ROOT / 'test/fixtures/brain-synthetic'},dst=/fixtures,readonly"]
    if private is not None:
        args += ["--user", f"{os.getuid()}:{os.getgid()}",
                 "--mount", f"type=bind,src={private},dst=/gate0-private"]
    args += [images["node"], "node", "--experimental-strip-types", "/gate0.mts", operation]
    if private is not None:
        args.append("/gate0-private/principal.json")
    return run(args, "Cognee " + operation, timeout=timeout, data=config, workload=True)


def auth_environment():
    # One JWT secret per Gate 0 run, set when phase b creates Cognee. Phases c-e never recreate it,
    # and a worker restart keeps the run's tokens valid. The secret exists only in the environment of
    # this one Compose process: never argv, a log, the report or evidence.
    return {**os.environ, "BRAIN_JWT_SECRET": secrets.token_hex(32)}


def check_auth_secret():
    run(COMPOSE + ["exec", "-T", "cognee", "sh", "-ec", 'test -n "$FASTAPI_USERS_JWT_SECRET"'],
        "Cognee auth secret is not pinned for this run", timeout=15, workload=True)


def wait_ready(check, label, seconds=120):
    until = monotonic() + seconds
    while not STOP.is_set() and monotonic() < until:
        try:
            check()
            return
        except Blocked:
            STOP.wait(1)
    raise Blocked(label)


def work(phase, directory, images, run_id, ready):
    if phase == "a":
        STOP.wait(30)
        return {}
    if phase == "b":
        start = monotonic()
        run(COMPOSE + ["-f", "-", "up", "-d", "--no-recreate", "--pull", "never", "--no-build", "cognee"],
            "Cognee cold start", timeout=120, data=compose_config(run_id), workload=True,
            env=auth_environment())
        wait_ready(lambda: client(images, run_id, "ready", timeout=12),
                   "Cognee did not become healthy with authentication enforced")
        check_auth_secret()
        ready.set()
        cold_ms = round((monotonic() - start) * 1000)
        STOP.wait(30)
        return {"cold_start_ms": cold_ms}
    private = private_path(directory, run_id)
    config = private / "principal.json"
    if phase == "c":
        private.mkdir(mode=0o700, parents=True)
        client(images, run_id, "bootstrap", private=private)
        check_private(config, 0o600, stat.S_ISREG)
        return {"ingestion_ms": int(client(images, run_id, "ingest", config.read_bytes(), timeout=625))}
    check_private(private, 0o700, stat.S_ISDIR)
    check_private(config, 0o600, stat.S_ISREG)
    if phase == "e":
        run(COMPOSE + ["-f", "-", "up", "-d", "--no-recreate", "--pull", "never", "--no-build", "temporal"],
            "Phase e test dependency startup", timeout=120,
            data=compose_config(run_id, phase_e_config(images)), workload=True)
        def temporal_ready():
            run(DOCKER + ["run", "--rm", "--pull=never", "--label", f"{PROJECT_LABEL}={PROJECT}",
                          "--label", f"{RUN_LABEL}={run_id}", "--network", resource_name("net", run_id),
                          "--cpus", "1", "--memory", "1g", "--memory-swap", "1g",
                          "--entrypoint", "temporal", images["temporal-schema"],
                          "operator", "cluster", "health", "--address", "temporal:7233"],
                "Temporal health", timeout=10, workload=True)
        wait_ready(temporal_ready, "Temporal did not become ready")
    times = [int(line) for line in client(images, run_id, "search", config.read_bytes(), timeout=525).splitlines()]
    if len(times) != 100:
        raise Blocked("Expected exactly 100 successful searches")
    return {"searches": len(times), "max_search_ms": max(times)}


def host_bytes_written(samples):
    if len(samples) < 2:
        return None
    first = samples[0]["host_write_counters"]
    end = samples[-1]["host_write_counters"]
    if first.keys() != end.keys() or any(end[key] < first[key] for key in first):
        raise Blocked("Host write counters changed devices or reset")
    return sum(end[key] - first[key] for key in first)


def summary(samples, metrics):
    result = dict(metrics)
    for key in ("host_rss_bytes", "host_cpu_pct", "cognee_rss_bytes", "cognee_cpu_pct",
                "cognee_disk_bytes", "runner_workers", "swap_bytes", "guest_mem_psi_avg60"):
        result["peak_" + key] = max((sample[key] for sample in samples if key in sample), default=None)
    for key in ("host_disk_free_bytes", "guest_disk_free_bytes", "host_mem_free_pct"):
        result["min_" + key] = min((sample[key] for sample in samples if key in sample), default=None)
    if len(samples) >= 2:
        start = samples[0]["swap_bytes"]
        result.update(swap_delta_bytes=samples[-1]["swap_bytes"] - start,
                      peak_swap_growth_bytes=max(sample["swap_bytes"] - start for sample in samples),
                      host_bytes_written=host_bytes_written(samples))
    return result


def observe(phase, directory, sizes, models, meta, samples, *, baseline_workers=DEFAULT_BASELINE_WORKERS):
    baseline = meta.get("resource_baseline_swap_bytes")
    ready = Event()
    if phase in "cde":
        ready.set()
    disk_counters = {}
    with ThreadPoolExecutor(max_workers=10) as pool:
        job = None
        try:
            tick = monotonic()
            while True:
                if STOP.is_set():
                    raise Blocked("Observation interrupted")
                sample = {}
                snapshot(pool, sample, phase, not samples, baseline,
                         (sizes["cognee"], models, meta["id"]) if phase != "a" else None,
                         require_cognee=ready.is_set(), disk_counters=disk_counters,
                         baseline_workers=baseline_workers)
                if baseline is None:
                    baseline = sample["swap_bytes"]
                if monotonic() >= tick + 5:
                    raise Blocked("S-9 sampling could not sustain the five-second cadence")
                if STOP.is_set():
                    raise Blocked("Observation interrupted")
                samples.append(sample)
                with (directory / f"{phase}.jsonl").open("a") as evidence:
                    evidence.write(json.dumps(sample) + "\n")
                if job is None:
                    if phase == "b":
                        meta["resource_baseline_swap_bytes"] = sample["swap_bytes"]
                        save(directory / "run.json", meta)
                        save(directory / "owns-project", {"id": meta["id"]})
                    job = pool.submit(work, phase, directory, meta["pins"], meta["id"], ready)
                elif job.done():
                    metrics = job.result()
                    result = summary(samples, metrics)
                    if phase != "a" and any(result[key] is None for key in
                                            ("peak_cognee_rss_bytes", "peak_cognee_cpu_pct", "peak_cognee_disk_bytes")):
                        raise Blocked("Missing Cognee CPU, RSS or footprint samples")
                    return result
                tick += 5
                if monotonic() >= tick:
                    raise Blocked("S-9 sampling could not sustain the five-second cadence")
                while not STOP.is_set() and monotonic() < tick:
                    if job.done():
                        # Surface workload failure immediately. A successful workload
                        # still gets the next scheduled sample as its end measurement.
                        job.result()
                        STOP.wait(max(0, tick - monotonic()))
                        break
                    STOP.wait(min(.2, max(0, tick - monotonic())))
        except BaseException:
            STOP.set()
            if job is not None:
                # The worker observes STOP and reaps its local commands before teardown.
                try:
                    job.result()
                except Exception:
                    pass
            raise


def preflight(phase, meta, sizes=None, models=None, *, baseline_workers=DEFAULT_BASELINE_WORKERS):
    runner_rule(workers(), phase, True, baseline_workers)
    docker_ready()
    with ThreadPoolExecutor(max_workers=9) as pool:
        sample = {}
        snapshot(pool, sample, phase, True, meta.get("resource_baseline_swap_bytes"),
                 (sizes["cognee"], models, meta["id"]) if sizes is not None else None,
                 require_cognee=sizes is not None, baseline_workers=baseline_workers)
    return sample


COLUMNS = {
    "peak_host_rss_bytes": "Host RSS (B)", "peak_host_cpu_pct": "Host CPU (% core)",
    "peak_cognee_rss_bytes": "Cognee RSS (B)", "peak_cognee_cpu_pct": "Cognee CPU (% core)",
    "swap_delta_bytes": "Swap Δ (B)", "peak_swap_growth_bytes": "Peak swap growth (B)",
    "host_bytes_written": "Host written (B)", "peak_cognee_disk_bytes": "Cognee footprint (B)",
    "ingestion_ms": "Ingestion (ms)", "cold_start_ms": "Cold start (ms)",
    "searches": "Searches", "max_search_ms": "Max search (ms)",
}

STOP_COLUMNS = {
    "peak_runner_workers": "Peak CI workers", "min_host_disk_free_bytes": "Min host free disk (B)",
    "min_guest_disk_free_bytes": "Min Colima free disk (B)", "peak_swap_bytes": "Peak swap used (B)",
    "min_host_mem_free_pct": "Min host memory free (%)", "peak_guest_mem_psi_avg60": "Peak Colima PSI avg60",
}

THRESHOLDS = [
    ("CPU / RAM / disk", "Cognee ≤ 2 CPU / 6 GiB / 10 GiB"),
    ("S-1 / S-2", "Zero CI workers before and during b–e"),
    ("S-3", "Host ≥ 40 GiB, Colima ≥ 8 GiB free"),
    ("S-4", "Swap used ≤ 512 MiB and run growth ≤ 256 MiB"),
    ("S-5", "Host memory free ≥ 25%"),
    ("S-6", "Colima memory PSI some avg60 ≤ 10"),
    ("S-7", "Ingest ≤ 600 s, each search ≤ 5 s"),
    ("S-8", "Zero Cognee OOM kills"),
    ("S-9", "Owner Mac mini and Colima reachable, metrics available"),
]


def measurement_table(rows, columns):
    print("| Phase | Status | " + " | ".join(columns.values()) + " |")
    print("| --- " * (len(columns) + 2) + "|")
    for phase, result in rows.items():
        values = [result["metrics"].get(key) for key in columns]
        cells = ["MEASURED " + str(value) if value is not None else "—" for value in values]
        print(f"| {phase} | {result['status']} | " + " | ".join(cells) + " |")
    print()


def report(directory):
    try:
        meta = load(directory / "run.json")
    except FileNotFoundError:
        meta = None
    print("# Gate 0 Owner sign-off")
    print()
    if meta is None:
        print("Run metadata unavailable (run.json is missing).")
    else:
        print(f"Run **{meta['id']}**, host **{meta['host']}**, SHA **{meta['sha']}**.")
        for name, ref in meta["pins"].items():
            print(f"- {name} `{ref}`")
        print()
        print("MEASURED cells use the run, host, SHA and image digests above.")
    print()
    rows = {}
    for phase in "abcde":
        file = directory / f"{phase}.json"
        rows[phase] = load(file) if file.exists() else {"status": "PENDING", "metrics": {}}
    baseline_workers = rows["a"].get("baseline_workers", DEFAULT_BASELINE_WORKERS)
    if rows["a"]["status"] != "PENDING":
        print(f"Phase a baseline worker requirement: {baseline_workers}.")
        if baseline_workers != DEFAULT_BASELINE_WORKERS:
            print(f"Owner-decided deviation. Decision reference: {rows['a']['owner_decision_ref']}")
        if baseline_workers == 0:
            print()
            print("**baseline without concurrent CI; CI interference not measured by phase a**")
        print()
    measurement_table(rows, COLUMNS)
    measurement_table(rows, STOP_COLUMNS)
    for phase, result in rows.items():
        if result["status"] == "BLOCKED":
            print(f"- Phase {phase} BLOCKED — {result['reason']}")
        check = directory / f"preflight-{phase}.json"
        if check.exists():
            print(f"- Preflight {phase} BLOCKED — {load(check)['reason']}")
    print()
    print("| Limit / stop rule | Initial threshold | Measured margin / Owner decision |")
    print("| --- | --- | --- |")
    for rule, threshold in THRESHOLDS:
        print(f"| {rule} | {threshold} | ___ |")
    print()
    complete = meta is not None and all(row["status"] == "MEASURED" for row in rows.values())
    print("Evidence complete: " + ("yes" if complete else "no"))
    print("Scoped cleanup verified: " + ("yes" if (directory / "cleanup.json").exists() else "no"))
    print("CI interference / Owner / date (ICT): ___")


def prepare_path(path):
    directory = Path(path).resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.stat()
    if not re.fullmatch(r"[A-Za-z0-9._-]+", directory.name):
        raise Blocked("Evidence directory basename must use letters, digits, dots, underscores or dashes")
    if info.st_mode & 0o077 or info.st_uid != os.getuid():
        raise Blocked("Run directory must be private (0700) and owned by the operator")
    return directory


def blocked_reason(error):
    return str(error) if isinstance(error, Blocked) else "Host measurement or evidence could not be read or written"


def record_blocked(path, reason, samples, evidence):
    try:
        metrics = summary(samples, {})
    except Exception:
        metrics = {}
    try:
        save(path, {"status": "BLOCKED", "reason": reason, "metrics": metrics, **evidence})
    except Exception:
        print("Could not persist BLOCKED evidence", file=sys.stderr)


# Owner decisions that authorize a Gate 0 deviation. The file is version controlled with this script and lands
# through the reviewed control PR; Gate 0 refuses a dirty or untracked checkout, so the run uses the registry at the
# reviewed SHA. The caller names a decision; it never supplies the record, its hash, date or signer.
DECISIONS = Path(__file__).with_name("owner-decisions.json")


def owner_decision(reference, registry=None, *, row=None):
    """Resolve a registered Owner decision authorizing the given row or a zero-worker phase a.

    Returns the registry fields recorded as evidence, or raises ValueError.
    """
    match = re.fullmatch(r"([a-z0-9-]+) (\d{4}-\d{2}-\d{2}) ([A-Z0-9-]+)",
                         reference if isinstance(reference, str) else "")
    if not match:
        raise ValueError("--owner-decision-ref must be '<source> <YYYY-MM-DD> <ID>' of a registered Owner decision")
    source, decided, identifier = match.groups()
    path = registry or DECISIONS
    try:
        raw = path.read_bytes()
        entries = json.loads(raw)["decisions"]
        if type(entries) is not list:
            raise ValueError("Owner decisions must be a list")
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError("Owner decision registry is unreadable") from None
    found = [entry for entry in entries if isinstance(entry, dict) and entry.get("id") == identifier]
    if len(found) != 1:
        raise ValueError(f"--owner-decision-ref {identifier} is not a registered Owner decision")
    entry = found[0]
    record = entry.get("record")
    if (entry.get("source"), entry.get("date")) != (source, decided):
        raise ValueError(f"--owner-decision-ref source or date disagrees with registered decision {identifier}")
    if entry.get("signer") != "Owner":
        raise ValueError(f"Registered decision {identifier} is not signed by the Owner")
    if (not isinstance(record, str) or hashlib.sha256(record.encode("utf-8")).hexdigest() != entry.get("record_sha256")
            or decided not in record or identifier not in record):
        raise ValueError(f"Registered decision {identifier} record does not match its digest, date and ID")
    scope = entry.get("authorizes")
    if row is None and scope != {"command": "gate0", "phase": "a", "baseline_workers": 0}:
        raise ValueError(f"Registered decision {identifier} does not authorize a zero-worker phase a")
    if row is not None:
        rows = scope.get("rows") if type(scope) is dict else None
        if type(rows) is not list or row not in rows:
            raise ValueError(f"Registered decision {identifier} does not authorize {row}")
    return {"id": identifier, "source": source, "date": decided, "signer": "Owner",
            "record_sha256": entry["record_sha256"], "registry_sha256": hashlib.sha256(raw).hexdigest()}


def require_clean_checkout():
    if run(["git", "status", "--porcelain", "--untracked-files=normal"], "checkout status").strip():
        raise Blocked("Use a clean checkout at the reviewed SHA")


def phase_order_error(directory, phase):
    if (directory / f"{phase}.jsonl").exists() or (directory / f"{phase}.json").exists():
        return "This phase has already started; preserve its evidence"
    for earlier in "abcde"[: "abcde".index(phase)]:
        path = directory / f"{earlier}.json"
        if not path.exists() or load(path)["status"] != "MEASURED":
            return f"Phase {earlier} must complete before {phase}"
    return None


def measure(directory, host, command, phase, *, baseline_workers=DEFAULT_BASELINE_WORKERS,
            owner_decision_ref=None, owner_decision_record=None):
    evidence = {"baseline_workers": baseline_workers, "owner_decision_ref": owner_decision_ref,
                "owner_decision": owner_decision_record} if phase == "a" else {}
    samples = []
    keep_project = False
    cleaned = False
    reason = None
    try:
        if command == "phase":
            rejection = phase_order_error(directory, phase)
            if rejection:
                keep_project = True
                raise Blocked(rejection)
        require_clean_checkout()
        expected = {"host": host, "pins": pins(),
                    "sha": run(["git", "rev-parse", "HEAD"], "Checkout SHA").strip()}
        meta_path = directory / "run.json"
        meta = load(meta_path) if meta_path.exists() else {**expected, "id": uuid4().hex}
        if any(meta[key] != value for key, value in expected.items()):
            raise Blocked("Run host, commit or pins have changed")
        if phase in "cde" and ownership_id(directory) != meta["id"]:
            raise Blocked("Gate 0 project is absent from this run")
        if command == "phase" and phase == "a" and baseline_workers != DEFAULT_BASELINE_WORKERS:
            # Keep the report available even if the deviating baseline fails preflight.
            save(meta_path, meta)
        preflight(phase, meta, baseline_workers=baseline_workers)
        if phase in "ab":
            no_project()
        sizes = image_sizes(meta["pins"])
        models = model_cache()
        if sizes["cognee"] + models > 10 * GiB:
            raise Blocked("Disk cap: Cognee image and models exceed 10 GiB")
        if command == "preflight":
            preflight(phase, meta, sizes if phase in "cde" else None, models,
                      baseline_workers=baseline_workers)
            keep_project = True
        else:
            save(meta_path, meta)
            result = observe(phase, directory, sizes, models, meta, samples,
                             baseline_workers=baseline_workers)
            if phase != "e":
                save(directory / f"{phase}.json", {"status": "MEASURED", "metrics": result, **evidence})
                keep_project = True
    except Exception as error:
        if keep_project:
            raise
        reason = blocked_reason(error)
    finally:
        if not keep_project:
            try:
                cleaned = teardown(directory)
            except Exception as error:
                cleanup_reason = blocked_reason(error) + "; scoped cleanup needs attention"
                reason = f"{reason}. {cleanup_reason}" if reason else cleanup_reason
    try:
        if cleaned:
            save(directory / "cleanup.json", {"utc": utc()})
        if reason is None and command == "phase" and phase == "e":
            save(directory / f"{phase}.json", {"status": "MEASURED", "metrics": result})
    except Exception as error:
        reason = reason or blocked_reason(error)
    if reason:
        if command == "phase" or cleaned or (directory / "owns-project").exists():
            name = f"preflight-{phase}" if command == "preflight" else phase
            record_blocked(directory / f"{name}.json", reason, samples, evidence)
        raise Blocked(reason) from None
    status = "READY" if command == "preflight" else "MEASURED"
    print(f"{status} phase {phase}")


def execute(args):
    directory = Path(args.run).resolve()
    if args.command == "report":
        report(directory)
        return
    host = host_check(args.host)
    directory = prepare_path(args.run)
    with open(directory / ".lock", "a") as lock, open(Path.home() / ".gogo-brain-gate0.lock", "a") as project_lock:
        for handle in (project_lock, lock):
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Blocked("A Gate 0 command is already running") from None
        if args.command == "cleanup":
            if teardown(directory):
                save(directory / "cleanup.json", {"utc": utc()})
            return
        measure(directory, host, args.command, args.phase or "b", baseline_workers=args.baseline_workers,
                owner_decision_ref=args.owner_decision_ref, owner_decision_record=args.owner_decision)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, help="private evidence directory")
    parser.add_argument("--host", help="short hostname of the Owner's Mac mini (not the SSH alias)")
    parser.add_argument("--baseline-workers", type=int, choices=(0, DEFAULT_BASELINE_WORKERS), default=None,
                        help="required ordinary CI workers in phase a (default: 2)")
    parser.add_argument("--owner-decision-ref", type=str.strip,
                        help="'<source> <YYYY-MM-DD> <ID>' of a decision in owner-decisions.json that authorizes "
                             "a phase-a baseline with zero workers")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight").add_argument("phase", choices="abcde", nargs="?")
    sub.add_parser("phase").add_argument("phase", choices="abcde")
    sub.add_parser("report")
    sub.add_parser("cleanup")
    args = parser.parse_args()
    if args.command != "report" and not args.host:
        parser.error("--host is required for this command")
    if args.baseline_workers is not None or args.owner_decision_ref is not None:
        if args.command not in ("phase", "preflight") or args.phase != "a":
            parser.error("baseline options are only valid for phase a or preflight a")
    if args.baseline_workers is None:
        args.baseline_workers = DEFAULT_BASELINE_WORKERS
    args.owner_decision = None
    if args.baseline_workers == 0:
        try:
            args.owner_decision = owner_decision(args.owner_decision_ref)
        except ValueError as error:
            parser.error(f"{error} for --baseline-workers 0")
    elif args.owner_decision_ref is not None:
        parser.error("--owner-decision-ref requires --baseline-workers 0")
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, lambda *_: STOP.set())
    try:
        execute(args)
    except Blocked as error:
        print("BLOCKED: " + str(error), file=sys.stderr)
        sys.exit(1)
    except Exception:
        print("BLOCKED: Gate 0 could not read or persist its operational state", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
