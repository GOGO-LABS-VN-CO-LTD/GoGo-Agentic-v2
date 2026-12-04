"""A3 S5 · dormant Temporal topology checker (design §3.1, §6.1; Owner D-1, D-2). Offline, no Docker.

Checks `a3-compose.json` (a Compose overlay for `compose.yml`) against the pin record `a3-pins.json`
and the repository's own Temporal pins in `src/temporal/topology.ts`:
- every image is `name:tag@sha256:<64 hex>`, equals its pin, `pull_policy: never`;
- Temporal server and admin-tools refs are byte-equal to `src/temporal/topology.ts`;
- no published port, no host network, no privileged mode, no Docker socket, only the internal network;
- every service drops all capabilities, sets no-new-privileges and has swap equal to memory;
- caps match the D-2 split, and the concurrent set (Cognee + registry + Temporal + suite + the TA S7
  recorder reservation) fits 4 CPU / 8192 MiB; admin jobs sit in the `admin` profile, each no larger
  than the suite slot it borrows, so they only run when the suite has yielded;
- `GOMEMLIMIT` is pinned below the Temporal memory cap;
- the suite never receives the bootstrap or Temporal credential;
- the legacy driver and workflow do not reference the overlay (dormant until S6/S11 wire it).
"""

import hashlib
import importlib.util
import json
import re
from pathlib import Path

_here = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("cops", _here / "cops.py")
cops = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cops)
Refused = cops.Refused

PINNED = re.compile(r"[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+@sha256:[a-f0-9]{64}")
CONCURRENT = ("registry", "temporal", "suite")
ADMIN = ("temporal-setup", "temporal-export")
IMAGE_PIN = {"registry": "registry", "temporal": "temporal", "suite": "suite",
             "temporal-setup": "temporalAdmin", "temporal-export": "temporalAdmin"}
SUITE_FORBIDDEN = ("A3_BOOTSTRAP_PASSWORD", "A3_TEMPORAL_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD", "SQL_PASSWORD")


def _mib(value):
    match = re.fullmatch(r"(\d+)([mg])", str(value))
    if not match:
        raise Refused("topology_memory_unit")
    return int(match.group(1)) * (1024 if match.group(2) == "g" else 1)


def topology_ts_pins(text):
    pins = dict(re.findall(r"export const (TEMPORAL_SERVER_IMAGE|TEMPORAL_SCHEMA_IMAGE) = '([^']+)';", text))
    if set(pins) != {"TEMPORAL_SERVER_IMAGE", "TEMPORAL_SCHEMA_IMAGE"}:
        raise Refused("topology_ts_pins_missing")
    return pins


def base_cognee_caps(text):
    """Cognee caps from the base compose.yml (the legacy file, read-only here)."""
    cpus = re.findall(r"^    cpus: (\S+)$", text, re.M)
    mem = re.findall(r"^    mem_limit: (\S+)$", text, re.M)
    swap = re.findall(r"^    memswap_limit: (\S+)$", text, re.M)
    image = re.findall(r"^    image: (\S+)$", text, re.M)
    if len(cpus) != 1 or len(mem) != 1 or len(swap) != 1 or len(image) != 1 or mem != swap:
        raise Refused("topology_base_compose")
    return {"cpus": float(cpus[0]), "memMiB": _mib(mem[0]), "image": image[0]}


def verify(compose, pins, topology_ts, base_compose, legacy_texts):
    """Raise Refused on the first violation; return the concurrent totals otherwise."""
    if type(compose) is not dict or set(compose) - {"name", "x-a3", "services", "networks", "volumes"}:
        raise Refused("topology_shape")
    if pins.get("status") != "dormant":
        raise Refused("topology_not_dormant")
    images, caps = pins["images"], pins["caps"]
    ts = topology_ts_pins(topology_ts)
    if images["temporal"] != ts["TEMPORAL_SERVER_IMAGE"] or images["temporalAdmin"] != ts["TEMPORAL_SCHEMA_IMAGE"]:
        raise Refused("topology_temporal_pin_drift")
    if pins["suite"]["image"] != images["suite"]:
        raise Refused("topology_suite_pin_drift")
    base = base_cognee_caps(base_compose)
    if base["image"] != images["cognee"] or base["cpus"] != caps["cognee"]["cpus"] or base["memMiB"] != caps["cognee"]["memMiB"]:
        raise Refused("topology_cognee_caps")
    if compose.get("networks") != {"brain-net": {"internal": True}}:
        raise Refused("topology_network_not_internal")
    services = compose["services"]
    if set(services) != set(CONCURRENT) | set(ADMIN):
        raise Refused("topology_services")
    for name, service in services.items():
        if not PINNED.fullmatch(str(service.get("image"))) or service["image"] != images[IMAGE_PIN[name]]:
            raise Refused("topology_image_not_pinned")
        if service.get("pull_policy") != "never" or service.get("restart") != "no":
            raise Refused("topology_pull_or_restart")
        if any(key in service for key in ("ports", "expose", "network_mode", "privileged", "devices", "pid", "ipc",
                                          "extra_hosts", "dns", "build")):
            raise Refused("topology_forbidden_key")
        if service.get("networks") != ["brain-net"]:
            raise Refused("topology_network_not_internal")
        if service.get("cap_drop") != ["ALL"] or service.get("security_opt") != ["no-new-privileges:true"]:
            raise Refused("topology_privileges")
        if service.get("mem_limit") != service.get("memswap_limit"):
            raise Refused("topology_swap")
        for volume in service.get("volumes", []):
            text = json.dumps(volume)
            if "docker.sock" in text or "/var/run" in text or "${HOME" in text or "~" in text:
                raise Refused("topology_forbidden_mount")
            if type(volume) is dict and (volume.get("type") != "bind" or volume.get("read_only") is not True):
                raise Refused("topology_writable_bind")
            if type(volume) is str and not re.fullmatch(r"[a-z][a-z0-9_-]*:/[^:]+", volume):
                raise Refused("topology_forbidden_mount")  # only named volumes in short form
        admin = name in ADMIN
        if admin != (service.get("profiles") == ["admin"]):
            raise Refused("topology_admin_profile")
        expected = caps["adminJob"] if admin else caps[name]
        if service.get("cpus") != expected["cpus"] or _mib(service.get("mem_limit")) != expected["memMiB"]:
            raise Refused("topology_caps")
    suite_env = services["suite"].get("environment", {})
    if any(key in suite_env for key in SUITE_FORBIDDEN) or any(key in json.dumps(services["suite"]) for key in SUITE_FORBIDDEN):
        raise Refused("topology_suite_holds_credential")
    if services["suite"].get("read_only") is not True:
        raise Refused("topology_suite_writable")
    for name, service in services.items():
        entry = " ".join(map(str, service.get("entrypoint", []) + service.get("command", [])))
        if "--pw" in entry or "--password" in entry:
            raise Refused("topology_password_in_argv")  # credentials travel by environment, never argv
    gomem = services["temporal"].get("environment", {}).get("GOMEMLIMIT", "")
    match = re.fullmatch(r"(\d+)MiB", gomem)
    if not match or int(match.group(1)) != caps["temporal"]["gomemlimitMiB"] \
            or int(match.group(1)) >= caps["temporal"]["memMiB"]:
        raise Refused("topology_gomemlimit")
    cpus = caps["cognee"]["cpus"] + caps["recorder"]["cpus"] + sum(caps[name]["cpus"] for name in CONCURRENT)
    mem = caps["cognee"]["memMiB"] + caps["recorder"]["memMiB"] + sum(caps[name]["memMiB"] for name in CONCURRENT)
    if cpus > caps["total"]["cpus"] or mem > caps["total"]["memMiB"] or caps["total"] != {"cpus": 4, "memMiB": 8192}:
        raise Refused("topology_envelope_exceeded")
    if caps["adminJob"]["cpus"] > caps["suite"]["cpus"] or caps["adminJob"]["memMiB"] > caps["suite"]["memMiB"]:
        raise Refused("topology_admin_exceeds_suite_slot")
    for text in legacy_texts:
        if "a3-compose" in text:
            raise Refused("topology_overlay_wired_while_dormant")
    return {"cpus": cpus, "memMiB": mem}


def verify_repository(root=None):
    root = Path(root) if root else _here.parent.parent
    deploy = root / "deploy" / "cognee"
    return verify(json.loads((deploy / "a3-compose.json").read_text()), json.loads((deploy / "a3-pins.json").read_text()),
                  (root / "src" / "temporal" / "topology.ts").read_text(), (deploy / "compose.yml").read_text(),
                  [(deploy / "run-real.sh").read_text(), (root / ".github" / "workflows" / "brain-real.yml").read_text()])


def repository_digest():
    """Bind the BR-24 cap to the checked-out topology and its pins."""
    root = _here.parent.parent
    files = ("deploy/cognee/compose.yml", "deploy/cognee/a3-compose.json",
             "deploy/cognee/a3-pins.json", "src/temporal/topology.ts")
    return cops.digest({name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in files})
