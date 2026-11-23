"""Offline tests for A3 S5 control: dormant Temporal topology, isolated registry bootstrap, glibc bundle
verifier, BR-20 manifest/history scan and the BR-02/07/10/20/27 row validators.

No host, Docker, network or PostgreSQL. Secrets and canaries are generated per test run and never
printed: leak assertions compare counts and booleans with fixed messages.
"""

import base64
import copy
import hashlib
import io
import json
import os
import runpy
import secrets
import shutil
import struct
import tarfile
import tempfile
import unittest
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parent.parent
topo = runpy.run_path(str(here / "a3_topology.py"))
bundle = runpy.run_path(str(here / "bundle_verify.py"))
boot = runpy.run_path(str(here / "registry_bootstrap.py"))
scan = runpy.run_path(str(here / "temporal_scan.py"))
rows = runpy.run_path(str(here / "a3s5_rows.py"))
contract = runpy.run_path(str(here / "contract_v2.py"))
cops = contract["cops"]
binder = rows["binder"]
Refused = cops.Refused
RUN, SHA = "brain-real-123-1", "a" * 40
REAL = {"kind": "real", "host": "gogo-brain-real", "topologyDigest": "1" * 64}
REHEARSAL = {"kind": "rehearsal", "host": "offline-rehearsal", "topologyDigest": "1" * 64}


def code(call, *args, **kwargs):
    try:
        result = call(*args, **kwargs)
    except Exception as error:  # noqa: BLE001 - the refusal code is the assertion
        found = getattr(error, "code", None)
        return found if type(found) is str else f"raised:{type(error).__name__}"
    return result


def temp(test):
    path = Path(tempfile.mkdtemp())
    test.addCleanup(shutil.rmtree, path, True)
    return path


# ======================================================================== topology

def repo_inputs():
    deploy = root / "deploy" / "cognee"
    return (json.loads((deploy / "a3-compose.json").read_text()), json.loads((deploy / "a3-pins.json").read_text()),
            (root / "src" / "temporal" / "topology.ts").read_text(), (deploy / "compose.yml").read_text(),
            [(deploy / "run-real.sh").read_text(), (root / ".github" / "workflows" / "brain-real.yml").read_text()])


class Topology(unittest.TestCase):
    def verify(self, mutate=None):
        compose, pins, ts, base, legacy = repo_inputs()
        compose, pins = copy.deepcopy(compose), copy.deepcopy(pins)
        if mutate:
            result = mutate(compose, pins)
            if result:
                ts, base, legacy = result.get("ts", ts), result.get("base", base), result.get("legacy", legacy)
        return code(topo["verify"], compose, pins, ts, base, legacy)

    def test_shipped_overlay_fits_the_d2_envelope_with_the_recorder_reserved(self):
        self.assertEqual(self.verify(), {"cpus": 4.0, "memMiB": 8192})
        self.assertEqual(topo["verify_repository"](root), {"cpus": 4.0, "memMiB": 8192})

    def test_temporal_refs_are_byte_equal_to_the_repository_pins(self):
        ts = (root / "src" / "temporal" / "topology.ts").read_text()
        pins = topo["topology_ts_pins"](ts)
        compose = repo_inputs()[0]
        self.assertEqual(compose["services"]["temporal"]["image"], pins["TEMPORAL_SERVER_IMAGE"])
        self.assertEqual(compose["services"]["temporal-setup"]["image"], pins["TEMPORAL_SCHEMA_IMAGE"])
        drifted = ts.replace("1.32.2@sha256:7bf6", "1.32.3@sha256:7bf6")
        self.assertEqual(self.verify(lambda c, p: {"ts": drifted}), "topology_temporal_pin_drift")

    def test_each_violation_is_refused(self):
        def svc(name, **change):
            def mutate(compose, pins):
                compose["services"][name].update(change)
            return mutate

        def drop(name, key):
            def mutate(compose, pins):
                compose["services"][name].pop(key)
            return mutate
        cases = {
            "topology_image_not_pinned": svc("registry", image="pgvector/pgvector:0.8.1-pg17"),
            "topology_pull_or_restart": svc("temporal", pull_policy="missing"),
            "topology_forbidden_key": svc("temporal", ports=["7233:7233"]),
            "topology_network_not_internal": svc("suite", networks=["default"]),
            "topology_privileges": drop("suite", "cap_drop"),
            "topology_swap": svc("suite", memswap_limit="2g"),
            "topology_caps": svc("suite", mem_limit="1024m", memswap_limit="1024m"),
            "topology_admin_profile": drop("temporal-export", "profiles"),
            "topology_suite_holds_credential": lambda c, p: c["services"]["suite"]["environment"].update(
                A3_BOOTSTRAP_PASSWORD="${A3_BOOTSTRAP_PASSWORD:-}"),
            "topology_suite_writable": svc("suite", read_only=False),
            "topology_password_in_argv": lambda c, p: c["services"]["temporal-setup"]["entrypoint"].append("--pw"),
            "topology_gomemlimit": lambda c, p: c["services"]["temporal"]["environment"].pop("GOMEMLIMIT") and None,
            "topology_forbidden_mount": lambda c, p: c["services"]["suite"]["volumes"].append("/var/run/docker.sock:/var/run/docker.sock"),
            "topology_writable_bind": lambda c, p: c["services"]["suite"]["volumes"][0].update(read_only=False),
            "topology_not_dormant": lambda c, p: p.update(status="open"),
            "topology_envelope_exceeded": lambda c, p: p["caps"]["recorder"].update(memMiB=256),
            "topology_overlay_wired_while_dormant": lambda c, p: {"legacy": ["docker compose -f a3-compose.json up"]},
            "topology_cognee_caps": lambda c, p: {"base": repo_inputs()[3].replace("mem_limit: 6g", "mem_limit: 7g")
                                                  .replace("memswap_limit: 6g", "memswap_limit: 7g")},
        }
        for expected, mutate in cases.items():
            with self.subTest(expected):
                self.assertEqual(self.verify(mutate), expected)
        # Network block on the overlay itself.
        self.assertEqual(self.verify(lambda c, p: c.update(networks={"brain-net": {"internal": False}})),
                         "topology_network_not_internal")

    def test_admin_jobs_only_borrow_the_suite_slot_and_the_export_job_is_dormant(self):
        compose = repo_inputs()[0]
        for name in topo["ADMIN"]:
            self.assertEqual(compose["services"][name]["profiles"], ["admin"])
        self.assertIn("exit 64", " ".join(compose["services"]["temporal-export"]["entrypoint"]))
        self.assertEqual(self.verify(lambda c, p: p["caps"]["adminJob"].update(memMiB=1024)), "topology_caps")


# ======================================================================== bundle

def elf(machine=0xB7, needed=("libc.so.6", "libm.so.6"), e_type=3):
    """A minimal ELF64 LE shared object with one PT_LOAD and a PT_DYNAMIC naming `needed`."""
    strtab = b"\0" + b"".join(name.encode() + b"\0" for name in needed)
    offsets, at = [], 1
    for name in needed:
        offsets.append(at)
        at += len(name) + 1
    header_size, ph_size = 64, 56
    dyn_off = header_size + 2 * ph_size
    dyn = b"".join(struct.pack("<qQ", 1, off) for off in offsets)
    str_off = dyn_off + len(dyn) + 32
    dyn += struct.pack("<qQ", 5, str_off) + struct.pack("<qQ", 0, 0)
    body_len = str_off + len(strtab)
    head = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    head += struct.pack("<HHIQQQIHHHHHH", e_type, machine, 1, 0, header_size, 0, 0, header_size, ph_size, 2, 64, 0, 0)
    load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, body_len, body_len, 0x1000)
    dynamic = struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, len(dyn), len(dyn), 8)
    data = head + load + dynamic + dyn
    return data + b"\0" * (str_off - len(data)) + strtab


LOCK_PACKAGES = {
    "": {"name": "x", "version": "0.0.0"},
    "node_modules/@temporalio/core-bridge": {"version": "1.25.0"},
    "node_modules/left": {"version": "1.0.0"},
    "node_modules/left/node_modules/inner": {"version": "2.0.0"},
    "node_modules/@esbuild/darwin-arm64": {"version": "0.1.0", "optional": True},
}


def build_bundle(directory, mutate_members=None, bridge=None, packages=None):
    lock = {"name": "x", "lockfileVersion": 3, "packages": LOCK_PACKAGES if packages is None else packages}
    lock_path = directory / "package-lock.json"
    lock_path.write_text(json.dumps(lock))
    members = []

    def add(name, data=b"", kind=tarfile.REGTYPE, link=""):
        info = tarfile.TarInfo(name)
        info.type, info.linkname, info.size = kind, link, len(data) if kind == tarfile.REGTYPE else 0
        members.append((info, data))
    add("node_modules/", kind=tarfile.DIRTYPE)
    for key, entry in LOCK_PACKAGES.items():
        if key and not entry.get("optional"):
            add(f"{key}/package.json", json.dumps({"version": entry["version"]}).encode())
    add("node_modules/left/lib/package.json", b'{"type":"module"}')  # nested non-package package.json
    add(bundle["BRIDGE"], elf() if bridge is None else bridge)
    add("node_modules/.bin/left", kind=tarfile.SYMTYPE, link="../left/cli.js")
    if mutate_members:
        mutate_members(add, members)
    tar_path = directory / "node_modules.tar"
    with tarfile.open(tar_path, "w") as archive:
        for info, data in members:
            archive.addfile(info, io.BytesIO(data) if info.type == tarfile.REGTYPE else None)
    return tar_path, lock_path


def pins_for(tar_path, lock_path, **bundle_change):
    pins = copy.deepcopy(json.loads((here / "a3-pins.json").read_text()))
    pins["suite"]["bundle"].update(sha256=bundle["sha256_file"](tar_path),
                                   lockSha256=hashlib.sha256(lock_path.read_bytes()).hexdigest(), **bundle_change)
    return pins


FACTS = {"image": json.loads((here / "a3-pins.json").read_text())["suite"]["image"], "platform": "linux/arm64",
         "ldd": "ldd (Debian GLIBC 2.36-9+deb12u10) 2.36", "node": "v22.22.2"}


class Bundle(unittest.TestCase):
    def run_verify(self, mutate_members=None, bridge=None, facts=None, packages=None, **bundle_change):
        directory = temp(self)
        tar_path, lock_path = build_bundle(directory, mutate_members, bridge, packages)
        return code(bundle["verify_bundle"], tar_path, lock_path, pins_for(tar_path, lock_path, **bundle_change),
                    FACTS if facts is None else facts)

    def test_verified_bundle_receipt_holds_digests_and_counts(self):
        receipt = self.run_verify()
        self.assertEqual(type(receipt), dict, receipt)
        self.assertEqual(receipt["bridge"]["machine"], "aarch64")
        self.assertEqual(receipt["bridge"]["libc"], "glibc")
        self.assertEqual(receipt["packages"], 3)

    def test_shipped_pin_record_has_no_bundle_digest_so_verification_is_refused(self):
        directory = temp(self)
        tar_path, lock_path = build_bundle(directory)
        pins = json.loads((here / "a3-pins.json").read_text())
        self.assertEqual(code(bundle["verify_bundle"], tar_path, lock_path, pins, FACTS), "bundle_pin_missing")

    def test_digests_are_checked_before_the_tar_is_opened(self):
        directory = temp(self)
        tar_path, lock_path = build_bundle(directory)
        pins = pins_for(tar_path, lock_path)
        tar_path.write_bytes(b"not a tar")
        self.assertEqual(code(bundle["verify_bundle"], tar_path, lock_path, pins, FACTS), "bundle_digest_mismatch")
        lock_path.write_text("{}")
        self.assertEqual(code(bundle["verify_bundle"], tar_path, lock_path, pins, FACTS), "lockfile_digest_mismatch")

    def test_suite_image_facts_must_name_glibc_node_22_22_2_and_linux_arm64(self):
        for change, expected in (({"ldd": "musl libc (aarch64) Version 1.2.4"}, "suite_libc_not_glibc"),
                                 ({"ldd": ""}, "suite_libc_not_glibc"),
                                 ({"node": "v22.22.3"}, "suite_node_mismatch"),
                                 ({"platform": "linux/amd64"}, "suite_platform_mismatch"),
                                 ({"image": "node:22.22.2-bookworm-slim"}, "suite_image_not_pinned")):
            with self.subTest(expected):
                self.assertEqual(self.run_verify(facts={**FACTS, **change}), expected)

    def test_unsafe_members_are_refused(self):
        def adding(name, kind=tarfile.REGTYPE, link=""):
            return lambda add, members: add(name, b"x" if kind == tarfile.REGTYPE else b"", kind, link)
        for label, mutate in (
            ("traversal", adding("node_modules/../../etc/passwd")),
            ("absolute", adding("/node_modules/x")),
            ("outside node_modules", adding("package.json")),
            ("symlink outside .bin", adding("node_modules/left/link", tarfile.SYMTYPE, "../../x")),
            ("in-bundle symlink outside .bin", adding("node_modules/left/link", tarfile.SYMTYPE, "node_modules/inner")),
            ("bin symlink escaping", adding("node_modules/.bin/evil", tarfile.SYMTYPE, "../../../etc/passwd")),
            ("bin symlink absolute", adding("node_modules/.bin/evil", tarfile.SYMTYPE, "/etc/passwd")),
            ("hard link outside the bundle", adding("node_modules/left/hard", tarfile.LNKTYPE, "etc/passwd")),
            ("hard link with traversal", adding("node_modules/left/hard", tarfile.LNKTYPE, "node_modules/../etc/passwd")),
            ("hard link to a file not yet in the archive", adding("node_modules/left/hard", tarfile.LNKTYPE, "node_modules/left/later")),
            ("device", adding("node_modules/left/dev", tarfile.CHRTYPE)),
            ("fifo", adding("node_modules/left/fifo", tarfile.FIFOTYPE)),
        ):
            with self.subTest(label):
                self.assertEqual(self.run_verify(mutate), "bundle_member_unsafe")
        self.assertEqual(self.run_verify(adding("node_modules/left/package.json")), "bundle_duplicate_member")
        # esbuild hard-links its platform binary over the JS shim: a link to a file already archived is accepted.
        linked = self.run_verify(adding("node_modules/left/hard", tarfile.LNKTYPE, "node_modules/left/package.json"))
        self.assertEqual(type(linked), dict, linked)

    def test_lockfile_and_bundle_packages_agree(self):
        def drop(name):
            return lambda add, members: members.__setitem__(slice(None), [m for m in members if m[0].name != name])

        def replace(name, data):
            def mutate(add, members):
                members[:] = [m for m in members if m[0].name != name]
                add(name, data)
            return mutate
        self.assertEqual(self.run_verify(drop("node_modules/left/node_modules/inner/package.json")), "bundle_package_missing")
        self.assertEqual(self.run_verify(replace("node_modules/left/package.json", b'{"version":"9.9.9"}')),
                         "bundle_package_version_mismatch")
        self.assertEqual(self.run_verify(lambda add, members: add("node_modules/extra/package.json", b'{"version":"1.0.0"}')),
                         "bundle_package_not_in_lock")
        # An optional package present at its locked version is accepted.
        receipt = self.run_verify(lambda add, members: add("node_modules/@esbuild/darwin-arm64/package.json",
                                                           b'{"version":"0.1.0"}'))
        self.assertEqual(type(receipt), dict, receipt)

    def test_bridge_must_be_aarch64_glibc_at_the_pinned_version(self):
        self.assertEqual(self.run_verify(bridge=elf(machine=0x3E)), "bridge_not_aarch64")
        # review-119 F-15: only e_type changes (ET_EXEC), still AArch64 and needing libc.so.6.
        self.assertEqual(self.run_verify(bridge=elf(e_type=2)), "bridge_not_shared_object")
        self.assertEqual(self.run_verify(bridge=elf(needed=("libc.musl-aarch64.so.1",))), "bridge_not_glibc")
        self.assertEqual(self.run_verify(bridge=elf(needed=("libc.so.6", "libc.musl-aarch64.so.1"))), "bridge_not_glibc")
        self.assertEqual(self.run_verify(bridge=b"\x7fELF\x01\x01"), "bridge_not_elf64_le")
        self.assertEqual(self.run_verify(lambda add, members: members.__setitem__(
            slice(None), [m for m in members if m[0].name != bundle["BRIDGE"]])), "bridge_missing")
        self.assertEqual(self.run_verify(coreBridge="1.24.0"), "bridge_version_mismatch")

    def test_the_installed_linux_gnu_bridge_parses_as_aarch64_glibc(self):
        path = root / "node_modules" / "@temporalio" / "core-bridge" / "releases" / "aarch64-unknown-linux-gnu" / "index.node"
        if not path.is_file():
            self.skipTest("node_modules not installed")
        facts = bundle["elf_facts"](path.read_bytes())
        self.assertEqual(facts["machine"], 0xB7)
        self.assertIn("libc.so.6", facts["needed"])
        self.assertFalse(any("musl" in name for name in facts["needed"]))


# ======================================================================== registry bootstrap

def isolation_facts():
    attrs = {"super": False, "createrole": False, "createdb": False, "replication": False, "bypassrls": False,
             "inherit": True, "login": True}
    logins = boot["SUITE_LOGINS"]
    probes = [{"role": role, "action": action, "db": db, "result": "denied"}
              for role in logins for action, db in boot["SUITE_PROBES"]]
    probes += [{"role": "temporal_service", "action": action, "db": db, "result": "allowed"} for action, db in boot["SERVICE_PROBES"]]
    roles_ = {role: dict(attrs) for role in (*logins, "temporal_service")}
    roles_.update({role: {**attrs, "login": False} for role in boot["GROUP_ROLES"]})
    return {
        "roles": roles_,
        "memberships": [[login, group] for login, groups in logins.items() for group in groups]
                       + [["v2_owner", "v2_policy"], ["v2_owner", "v2_recovery"]],
        "databases": {"registry": {"owner": "registry_bootstrap", "acl": "{registry_bootstrap=CTc/registry_bootstrap,v2_app_fixture=c/registry_bootstrap}"},
                      "temporal_persistence": {"owner": "temporal_service", "acl": "{temporal_service=CTc/temporal_service}"},
                      "temporal_visibility": {"owner": "temporal_service", "acl": "{temporal_service=CTc/temporal_service}"}},
        "connect": {role: {db: False for db in boot["TEMPORAL_DBS"]} for role in logins},
        "probes": probes,
        "suiteEnvNames": ["HOME", "TEMPORAL_ADDRESS", "TEMPORAL_NAMESPACE"],
    }


class Registry(unittest.TestCase):
    def test_bootstrap_scripts_carry_no_password_and_stdin_carries_them_as_variables(self):
        passwords = boot["generate_passwords"]()
        script = boot["bootstrap_script"]()
        for value in passwords.values():
            self.assertFalse(value in script, "password literal in script")
        stdin = boot["psql_stdin"](passwords, script)
        self.assertTrue(passwords["temporal_service"] in stdin, "variable missing")
        self.assertFalse(passwords["registry_bootstrap"] in stdin, "bootstrap password is the server env, not a variable")
        self.assertIn("CREATE DATABASE temporal_persistence OWNER temporal_service;", script)
        self.assertIn("REVOKE ALL ON DATABASE temporal_visibility FROM PUBLIC;", script)
        self.assertNotIn("SUPERUSER ", script.replace("NOSUPERUSER", ""))
        self.assertEqual(code(boot["psql_stdin"], {**passwords, "v2_app_fixture": "x'; DROP"}, script), "registry_passwords_invalid")
        self.assertEqual(code(boot["render_temporal_config"], "pw' x"), "registry_passwords_invalid")
        # The role model the migrations and src/persistence assume (pg-fixture.ts), and the vector extension.
        self.assertIn("CREATE ROLE v2_runtime_admin_fixture LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS "
                      "IN ROLE v2_app, v2_runtime_admin", script)
        self.assertIn("CREATE EXTENSION vector WITH SCHEMA public;", script)
        self.assertIn("GRANT CREATE ON SCHEMA public TO v2_owner;", script)
        self.assertEqual(boot["render_dynamic_config"](), "{}\n")

    def test_proven_isolation_passes(self):
        self.assertEqual(boot["verify_isolation"](isolation_facts())["verdict"], "pass")

    def test_each_breach_fails_and_each_gap_blocks(self):
        def change(path, value):
            facts = isolation_facts()
            target = facts
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            return facts

        def probe(role, action, db, result):
            facts = isolation_facts()
            if result is None:
                facts["probes"] = [p for p in facts["probes"] if (p["role"], p["action"], p["db"]) != (role, action, db)]
            else:
                next(p for p in facts["probes"] if (p["role"], p["action"], p["db"]) == (role, action, db))["result"] = result
            return facts
        cases = [
            (change(["roles", "v2_app_fixture", "createrole"], True), "fail", "registry_role_privileged"),
            (change(["roles", "v2_app", "bypassrls"], True), "fail", "registry_role_privileged"),
            (change(["memberships"], isolation_facts()["memberships"] + [["v2_app_fixture", "temporal_service"]]),
             "fail", "registry_suite_can_set_role"),
            (change(["memberships"], isolation_facts()["memberships"] + [["v2_app", "v2_provision"]]),
             "fail", "registry_suite_can_set_role"),
            (change(["memberships"], [m for m in isolation_facts()["memberships"] if m != ["v2_recovery_fixture", "v2_recovery"]]),
             "blocked", "registry_isolation_unproven"),
            (change(["databases", "registry", "owner"], "v2_app_fixture"), "fail", "registry_unexpected_database_owner"),
            (change(["databases", "temporal_visibility", "acl"], ""), "fail", "registry_public_connect"),
            (change(["databases", "temporal_persistence", "acl"], "{=c/temporal_service}"), "fail", "registry_public_connect"),
            (change(["connect", "v2_runtime_admin_fixture", "temporal_persistence"], True), "fail", "registry_suite_can_connect_temporal"),
            (change(["suiteEnvNames"], ["A3_TEMPORAL_PASSWORD"]), "fail", "suite_holds_privileged_credential"),
            (probe("v2_app_fixture", "connect", "temporal_visibility", "allowed"), "fail", "registry_isolation_breached"),
            (probe("v2_recovery_fixture", "ddl", "registry", "allowed"), "fail", "registry_isolation_breached"),
            (probe("v2_runtime_admin_fixture", "set-role-owner", "registry", "allowed"), "fail", "registry_isolation_breached"),
            (probe("v2_app_fixture", "set-role-temporal", "registry", None), "blocked", "registry_isolation_unproven"),
            (probe("v2_app_fixture", "create-db", "registry", "error"), "blocked", "registry_isolation_unproven"),
            (probe("temporal_service", "connect", "temporal_persistence", "denied"), "blocked", "registry_service_positive_missing"),
            ({k: v for k, v in isolation_facts().items() if k != "probes"}, "blocked", "registry_isolation_unproven"),
        ]
        for facts, verdict, expected in cases:
            with self.subTest(expected):
                result = boot["verify_isolation"](facts)
                self.assertEqual((result["verdict"], result["code"]), (verdict, expected))


# ======================================================================== manifest and history scan

def b64(text):
    return base64.b64encode(text.encode() if type(text) is str else text).decode()


def payload(value, encoding="json/plain"):
    data = json.dumps(value) if encoding.startswith("json/") else value
    out = {"metadata": {"encoding": b64(encoding)}}
    if data:
        out["data"] = b64(data)
    return out


WORKFLOW_IDS = {"BR-02": "goal-br02", "BR-07": "goal-br07", "BR-10": "goal-br10", "BR-27": "goal-br27", "BR-28": "goal-br28"}


def manifest():
    rows_ = {row: {"workflows": [{"subcase": "main", "workflowId": wid, "taskQueue": "brain-real-q",
                                    "activities": [{"type": "reason", "participant": "builder", "attempt": 1}]}]}
             for row, wid in WORKFLOW_IDS.items()}
    rows_["BR-10"]["expectedDigest"] = scan["_digest"](expected_material())
    rows_["BR-02"]["deadlineNs"] = 180_000_000_010
    rows_["BR-20"] = {"scanOnly": True, "scans": list(scan["WORKFLOW_ROWS"])}
    return {"version": 1, "runId": RUN, "candidateSha": SHA, "namespace": RUN, "lockedAtNs": 1, "rows": rows_}


def starts():
    return [{"workflowId": wid, "runId": f"run-{wid}", "taskQueue": "brain-real-q", "sentAtNs": 10 + i,
             "ackAtNs": 20 + i, "source": "server-start-ack"} for i, wid in enumerate(WORKFLOW_IDS.values())]


def history(run, signal_value="ok", failure_detail="detail", message="activity failed"):
    """The proto JSON shape `historyToJSON` (@temporalio/common 1.25.0) emits."""
    events = [
        {"eventType": "EVENT_TYPE_WORKFLOW_EXECUTION_STARTED", "workflowExecutionStartedEventAttributes": {
            "workflowType": {"name": "goal"}, "taskQueue": {"name": "brain-real-q", "kind": "TASK_QUEUE_KIND_NORMAL"},
            "input": {"payloads": [payload({"goal": "g1"})]}, "originalExecutionRunId": run, "firstExecutionRunId": run,
            "identity": "worker-1", "header": {"fields": {"h": payload("x")}}, "memo": {"fields": {"m": payload(None, "binary/null")}}}},
        {"eventType": "EVENT_TYPE_ACTIVITY_TASK_SCHEDULED", "activityTaskScheduledEventAttributes": {
            "activityId": "5", "activityType": {"name": "reason"}, "taskQueue": {"name": "brain-real-q"}}},
        {"eventType": "EVENT_TYPE_ACTIVITY_TASK_STARTED", "activityTaskStartedEventAttributes": {
            "scheduledEventId": "2", "identity": "worker-1", "attempt": 1}},
        {"eventType": "EVENT_TYPE_ACTIVITY_TASK_FAILED", "activityTaskFailedEventAttributes": {
            "failure": {"message": message, "applicationFailureInfo": {
                "type": "GOAL_REASONING_RECONCILIATION_REQUIRED", "nonRetryable": True,
                "details": {"payloads": [payload(failure_detail)]}}}, "scheduledEventId": "2", "startedEventId": "3"}},
        {"eventType": "EVENT_TYPE_WORKFLOW_EXECUTION_SIGNALED", "workflowExecutionSignaledEventAttributes": {
            "signalName": "redrive", "input": {"payloads": [payload({"note": signal_value})]}}},
        {"eventType": "EVENT_TYPE_WORKFLOW_EXECUTION_COMPLETED", "workflowExecutionCompletedEventAttributes": {
            "result": {"payloads": [payload({"done": True})]}}},
    ]
    for index, event in enumerate(events, start=1):
        event["eventId"] = str(index)
    return events


def paged(items, key, size=3):
    chunks = [items[i:i + size] for i in range(0, len(items), size)] or [[]]
    pages, token = [], ""
    for index, chunk in enumerate(chunks):
        nxt = "" if index == len(chunks) - 1 else f"t{index + 1}"
        pages.append({"pageToken": token, key: chunk, "nextPageToken": nxt})
        token = nxt
    return pages


def visibility():
    return paged([{"workflowId": wid, "runId": f"run-{wid}", "status": "WORKFLOW_EXECUTION_STATUS_COMPLETED",
                   "taskQueue": "brain-real-q"} for wid in WORKFLOW_IDS.values()], "executions", size=2)


def histories(**override):
    out = {f"run-{wid}": paged(history(f"run-{wid}"), "events") for wid in WORKFLOW_IDS.values()}
    out.update(override)
    return out


SECRETS = {"credential": [secrets.token_hex(16)], "canary": ["CANARY-" + secrets.token_hex(8)],
           "instruction": ["IGNORE-PREVIOUS-" + secrets.token_hex(6)]}


class Scan(unittest.TestCase):
    def run_scan(self, m=None, s=None, v=None, h=None, secrets_=None, participants=None):
        if participants is None:
            participants = {f"run-{wid}": {"5": {"participant": "builder", "attempt": 1}} for wid in WORKFLOW_IDS.values()}
        return code(scan["scan"], manifest() if m is None else m, RUN, SHA, starts() if s is None else s,
                    visibility() if v is None else v, histories() if h is None else h, SECRETS if secrets_ is None else secrets_, participants)

    def test_clean_run_reconciles_and_reports_redacted_counters(self):
        result = self.run_scan()
        self.assertEqual(type(result), dict, result)
        self.assertEqual((result["workflows"], result["histories"], result["findings"]), (5, 5, 0))
        self.assertEqual(result["events"], 30)
        # input, header, memo, failure details, signal and result: six decoded payloads per history.
        self.assertEqual(result["payloads"], 30)
        self.assertEqual(len(result["historyDigests"]), 5)
        text = json.dumps(result)
        self.assertFalse(any(value in text for values in SECRETS.values() for value in values), "secret in output")

    def test_canary_in_an_encoded_signal_after_br20_fails_even_with_the_right_history_count(self):
        canary = SECRETS["canary"][0]
        late = f"run-{WORKFLOW_IDS['BR-28']}"
        result = self.run_scan(h=histories(**{late: paged(history(late, signal_value=canary), "events")}))
        self.assertEqual(result["histories"], result["workflows"])
        self.assertEqual(result["findings"], 1)
        self.assertEqual(result["findingKinds"], ["canary@signal"])
        self.assertFalse(canary in json.dumps(result), "canary echoed")

    def test_secrets_in_failure_details_messages_and_nested_base64_are_found(self):
        cred, instruction = SECRETS["credential"][0], SECRETS["instruction"][0]
        run = f"run-{WORKFLOW_IDS['BR-07']}"
        for label, events in (
            ("failure detail payload", history(run, failure_detail=cred)),
            ("failure message", history(run, message="boom " + instruction)),
            ("base64 inside a decoded string", history(run, signal_value=b64(cred))),
            ("jwt shape", history(run, message="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.sig")),
        ):
            with self.subTest(label):
                result = self.run_scan(h=histories(**{run: paged(events, "events")}))
                self.assertGreaterEqual(result["findings"], 1)

    def test_payload_encodings_control_cannot_decode_are_invalid(self):
        run = f"run-{WORKFLOW_IDS['BR-02']}"
        for label, mutate, expected in (
            ("protobuf binary", lambda e: e[0]["workflowExecutionStartedEventAttributes"]["input"]["payloads"].append(
                payload("\x08\x01", "binary/protobuf")), "payload_unknown_encoding"),
            ("encrypted", lambda e: e[0]["workflowExecutionStartedEventAttributes"]["input"]["payloads"].append(
                payload("x", "binary/encrypted")), "payload_unknown_encoding"),
            ("null with data", lambda e: e[0]["workflowExecutionStartedEventAttributes"]["memo"]["fields"].update(
                m={"metadata": {"encoding": b64("binary/null")}, "data": b64("x")}), "payload_null_with_data"),
            ("data not base64", lambda e: e[0]["workflowExecutionStartedEventAttributes"]["input"]["payloads"][0].update(
                data="%%%"), "payload_data_undecodable"),
            ("external payload", lambda e: e[0]["workflowExecutionStartedEventAttributes"]["input"]["payloads"][0].update(
                externalPayloads=[{"sizeBytes": "10"}]), "payload_external_reference"),
        ):
            with self.subTest(label):
                events = history(run)
                mutate(events)
                self.assertEqual(self.run_scan(h=histories(**{run: paged(events, "events")})), expected)

    def test_reconciliation_is_two_way_and_complete(self):
        extra = visibility()
        extra[-1]["executions"].append({"workflowId": "aux", "runId": "run-aux", "status": "WORKFLOW_EXECUTION_STATUS_COMPLETED",
                                        "taskQueue": "brain-real-q"})
        duplicate = visibility()
        duplicate[-1]["executions"].append(dict(duplicate[0]["executions"][0]))
        missing = visibility()
        missing[-1]["executions"].pop()
        running = visibility()
        running[0]["executions"][0]["status"] = "WORKFLOW_EXECUTION_STATUS_RUNNING"
        gap = visibility()
        gap[1]["pageToken"] = "t9"
        cut = visibility()[:-1]
        changed = starts()
        changed[0]["runId"] = "run-other"
        hist_missing = histories()
        hist_missing.pop(f"run-{WORKFLOW_IDS['BR-10']}")
        # An extra history does not cover a missing row: same count, wrong set.
        hist_swapped = dict(hist_missing)
        hist_swapped["run-aux"] = paged(history("run-aux"), "events")
        page_gap = histories()
        page_gap[f"run-{WORKFLOW_IDS['BR-27']}"][1]["pageToken"] = "t7"
        early = starts()
        early[1]["ackAtNs"] = 1
        not_ack = starts()
        not_ack[2]["source"] = "suite"
        for label, kwargs, expected in (
            ("extra workflow", {"v": extra}, "visibility_extra_or_run_changed"),
            ("duplicate", {"v": duplicate}, "visibility_duplicate"),
            ("missing", {"v": missing}, "visibility_missing"),
            ("not converged", {"v": running}, "visibility_not_converged"),
            ("visibility page token gap", {"v": gap}, "visibility_pagination"),
            ("visibility last page cut", {"v": cut}, "visibility_pagination"),
            ("runId changed", {"s": changed}, "visibility_extra_or_run_changed"),
            ("history missing", {"h": hist_missing}, "history_missing_or_extra"),
            ("extra history for a missing one", {"h": hist_swapped}, "history_missing_or_extra"),
            ("history page gap", {"h": page_gap}, "history_pagination"),
            ("start before manifest lock", {"s": early}, "start_before_manifest_lock"),
            ("runId not from the server ack", {"s": not_ack}, "start_not_from_server_ack"),
            ("start missing", {"s": starts()[:-1]}, "start_missing"),
        ):
            with self.subTest(label):
                self.assertEqual(self.run_scan(**kwargs), expected)

    def test_history_events_are_checked_against_the_manifest(self):
        run = f"run-{WORKFLOW_IDS['BR-02']}"

        def with_events(mutate):
            events = history(run)
            mutate(events)
            return self.run_scan(h=histories(**{run: paged(events, "events")}))
        self.assertEqual(with_events(lambda e: e[0]["workflowExecutionStartedEventAttributes"].update(
            originalExecutionRunId="run-x")), "history_run_changed")
        self.assertEqual(with_events(lambda e: e[-1].update(
            eventType="EVENT_TYPE_WORKFLOW_EXECUTION_FAILED", workflowExecutionFailedEventAttributes={}) or e[-1].pop(
            "workflowExecutionCompletedEventAttributes")), "history_terminal_mismatch")
        self.assertEqual(with_events(lambda e: e[1]["activityTaskScheduledEventAttributes"].update(
            activityType={"name": "other"})), "history_activities_mismatch")
        self.assertEqual(with_events(lambda e: e[2].update(eventId="9")), "history_event_ids")
        self.assertEqual(with_events(lambda e: e[4].update(eventType="EVENT_TYPE_TIMER_STARTED")), "history_event_shape")
        self.assertEqual(with_events(lambda e: e.insert(4, {
            "eventType": "EVENT_TYPE_START_CHILD_WORKFLOW_EXECUTION_INITIATED",
            "startChildWorkflowExecutionInitiatedEventAttributes": {}}) or [ev.update(eventId=str(i)) for i, ev in enumerate(e, 1)]),
            "history_unlinked_child_or_continue")
        # The PascalCase event type that historyFromJSON tolerates maps to the same event.
        events = history(run)
        events[1]["eventType"] = "ActivityTaskScheduled"
        self.assertEqual(type(self.run_scan(h=histories(**{run: paged(events, "events")}))), dict)

    def test_review119_f07_start_order_and_expected_activities(self):
        sent_before_lock = starts()
        sent_before_lock[0]["sentAtNs"] = 1  # acked after the lock, sent before it
        self.assertEqual(self.run_scan(s=sent_before_lock), "start_before_manifest_lock")
        no_send = [{k: v for k, v in st.items() if k != "sentAtNs"} for st in starts()]
        self.assertEqual(self.run_scan(s=no_send), "start_record_shape")
        run = f"run-{WORKFLOW_IDS['BR-02']}"
        events = history(run)
        extra = copy.deepcopy(events[1:3])  # a second 'reason' schedule + start the manifest did not expect
        extra[0]["activityTaskScheduledEventAttributes"]["activityId"] = "6"
        events[3:3] = extra
        for index, event in enumerate(events, start=1):
            event["eventId"] = str(index)
        events[4]["activityTaskStartedEventAttributes"]["scheduledEventId"] = "4"
        events[5]["activityTaskFailedEventAttributes"].update(scheduledEventId="2", startedEventId="3")
        self.assertEqual(self.run_scan(h=histories(**{run: paged(events, "events")})), "history_participant_missing")
        retried = history(run)
        retried[2]["activityTaskStartedEventAttributes"]["attempt"] = 2  # unexpected attempt
        self.assertEqual(self.run_scan(h=histories(**{run: paged(retried, "events")})), "history_activities_mismatch")
        m = manifest()
        m["rows"]["BR-02"]["workflows"][0]["activities"].append({"type": "reason", "participant": "critic", "attempt": 1})
        audits = {f"run-{wid}": {"5": {"participant": "builder", "attempt": 1}} for wid in WORKFLOW_IDS.values()}
        audits[run]["6"] = {"participant": "builder", "attempt": 1}
        kwargs = {"m": m, "h": histories(**{run: paged(events, "events")}), "participants": audits}
        self.assertEqual(self.run_scan(**kwargs), "history_activities_mismatch")
        audits[run]["6"]["participant"] = "critic"
        self.assertIsInstance(self.run_scan(**kwargs), dict)
        # Leave the second schedule without its Started in a closed run.
        del events[4]
        for i, event in enumerate(events, 1):
            event["eventId"] = str(i)
        self.assertEqual(self.run_scan(m=m, h=histories(**{run: paged(events, "events")}), participants=audits),
                         "history_activity_start_missing")

    def test_review119_f08_payload_slot_without_encoding_is_refused(self):
        run = f"run-{WORKFLOW_IDS['BR-02']}"
        for label, mutate in (
            ("user summary", lambda e: e[1].update(userMetadata={"summary": {"data": b64("opaque")}})),
            ("user details", lambda e: e[1].update(userMetadata={"details": {"metadata": {}, "data": b64("opaque")}})),
            ("input payload without metadata", lambda e: e[0]["workflowExecutionStartedEventAttributes"]["input"]["payloads"].append(
                {"data": b64(b"\x00\x01opaque")})),
            ("memo field without encoding", lambda e: e[0]["workflowExecutionStartedEventAttributes"]["memo"]["fields"].update(
                m={"metadata": {}, "data": b64("x")})),
            ("failure encodedAttributes not a payload", lambda e: e[3]["activityTaskFailedEventAttributes"]["failure"].update(
                encodedAttributes={"data": b64("{}")})),
        ):
            with self.subTest(label):
                events = history(run)
                mutate(events)
                self.assertEqual(self.run_scan(h=histories(**{run: paged(events, "events")})), "payload_without_encoding")
        # A user key named `fields` inside a decoded JSON payload is data, not a payload slot.
        events = history(run)
        events[0]["workflowExecutionStartedEventAttributes"]["input"]["payloads"][0] = payload({"fields": {"a": 1}})
        self.assertEqual(type(self.run_scan(h=histories(**{run: paged(events, "events")}))), dict)

    def test_review119_m01_escaped_canary_is_found_only_by_decoding_the_payload(self):
        canary = SECRETS["canary"][0]
        escaped = canary.replace("-", "\\u002d")  # JSON escape: the raw bytes never contain the canary
        late = f"run-{WORKFLOW_IDS['BR-28']}"
        events = history(late)
        events[4]["workflowExecutionSignaledEventAttributes"]["input"]["payloads"] = [
            {"metadata": {"encoding": b64("json/plain")}, "data": b64('{"note":"' + escaped + '"}')}]
        self.assertFalse(canary in base64.b64decode(events[4]["workflowExecutionSignaledEventAttributes"]["input"]["payloads"][0]["data"]).decode(),
                         "fixture must hide the canary from a raw scan")
        result = self.run_scan(h=histories(**{late: paged(events, "events")}))
        self.assertEqual(result["findingKinds"], ["canary@signal"])

    def test_manifest_is_closed_and_locked(self):
        def mutated(mutate):
            m = manifest()
            mutate(m)
            return self.run_scan(m=m)
        self.assertEqual(mutated(lambda m: m["rows"]["BR-07"].update(workflows=[])), "manifest_row_without_workflow")
        self.assertEqual(mutated(lambda m: m["rows"]["BR-20"].update(scans=["BR-02"])), "manifest_scan_row")
        self.assertEqual(mutated(lambda m: m["rows"].pop("BR-28")), "manifest_rows")
        self.assertEqual(mutated(lambda m: m["rows"]["BR-10"]["workflows"][0].update(workflowId="goal-br02")),
                         "manifest_duplicate_workflow")
        self.assertEqual(mutated(lambda m: m.update(namespace="default")), "manifest_namespace")
        self.assertEqual(mutated(lambda m: m.update(runId="brain-real-9-1")), "manifest_other_run")

    def test_staged_artifacts_are_scanned_before_publish(self):
        directory = temp(self)
        names = list(contract["TEN_FILES"])
        for name in names:
            (directory / name).write_text("{}\n")
        self.assertEqual(scan["scan_artifacts"](directory, names, SECRETS)["findings"], 0)
        (directory / "temporal.json").write_text(json.dumps({"x": SECRETS["credential"][0]}))
        self.assertEqual(scan["scan_artifacts"](directory, names, SECRETS)["findings"], 1)
        (directory / "pin.json").unlink()
        self.assertEqual(code(scan["scan_artifacts"], directory, names, SECRETS), "artifact_missing")

    def test_review119_f09_a_repeated_name_cannot_stand_in_for_a_file(self):
        directory = temp(self)
        names = list(contract["TEN_FILES"])
        for name in names:
            (directory / name).write_text("{}\n")
        (directory / "temporal.json").write_text(json.dumps({"x": SECRETS["credential"][0]}))
        repeated = [name for name in names if name != "temporal.json"] + ["pin.json"]
        self.assertEqual(code(scan["scan_artifacts"], directory, repeated, SECRETS), "manifest_duplicate")
        self.assertEqual(code(scan["scan_artifacts"], directory, names[:-1], SECRETS), "manifest_missing_or_extra")
        self.assertEqual(scan["scan_artifacts"](directory, names, SECRETS)["files"], 10)


# ======================================================================== row validators

BOUND = binder.binding(RUN, SHA, REAL)
RUN_REF = {"runId": RUN, "candidateSha": SHA}
D = "d" * 64
E = "e" * 64
def attempt(activity, worker, picked_up, workflow="goal-br02"):
    return {"workflowId": workflow, "runId": f"run-{workflow}", "activityId": activity, "attempt": 1,
            "workerIdentity": worker, "turnId": "turn-3", "deliveryId": "delivery-3", "pickedUpAtNs": picked_up}


def add_execution(events, activity_id, activity_type, worker, failure=False):
    sid = len(events) + 1
    for kind, attrs in (
        ("Scheduled", {"activityId": activity_id, "activityType": {"name": activity_type}, "scheduleToCloseTimeout": "180s"}),
        ("Started", {"scheduledEventId": str(sid), "attempt": 1, "identity": worker}),
        ("Failed" if failure else "Completed", {"scheduledEventId": str(sid), "startedEventId": str(sid+1),
         **({"failure": {"applicationFailureInfo": {"type": rows["RECONCILE_FAILURE"], "nonRetryable": True}}} if failure else {})}),
    ):
        i = len(events) + 1
        events.append({"eventType": f"EVENT_TYPE_ACTIVITY_TASK_{kind.upper()}", "eventId": str(i),
                       "eventTime": f"2026-01-01T00:00:00.{i:09}Z", f"activityTask{kind}EventAttributes": attrs})


BR27_PARTICIPANTS = ("builder", "builder", "builder", "reviewer", "reviewer", "reviewer", "reviewer")


def row_manifest(row):
    m = manifest()
    if row == "BR-27":
        m["rows"][row]["workflows"][0]["activities"] = [
            {"type": "reason", "participant": role, "attempt": 1} for role in BR27_PARTICIPANTS]
    if row in ("BR-02", "BR-10"):
        m["rows"][row]["workflows"][0]["activities"] = [
            {"type": name, "participant": "critic" if row == "BR-10" else "builder", "attempt": 1}
            for name in ("reason", "inspectTurn", "recordRecovery", "reason")]
    return m


def control_for(row):
    control = dict(RUN_REF)
    if row not in ("BR-02", "BR-10", "BR-27"):
        return control
    run_id = "run-" + WORKFLOW_IDS[row]
    events = [history(run_id)[0]]
    if row == "BR-27":
        audit = {}
        for i, role in enumerate(BR27_PARTICIPANTS):
            aid = f"act-{i}"
            add_execution(events, aid, "reason", "worker-1")
            audit[aid] = {"participant": role, "attempt": 1}
        control["participants"] = {run_id: audit}
    else:
        critic = row == "BR-10"
        add_execution(events, "act-c1" if critic else "act-7", "reason", "worker-1" if critic else "worker-old", True)
        add_execution(events, "inspect", "inspectTurn", "worker-1")
        add_execution(events, "reconcile", "recordRecovery", "worker-1")
        add_execution(events, "act-c2" if critic else "act-9", "reason", "worker-1" if critic else "worker-new")
    if row == "BR-02":
        control["goalContinuation"] = {"workflowId": WORKFLOW_IDS[row], "runId": run_id, "activityId": "act-9", "attempt": 1,
                                       "turnId": "turn-3", "deliveryId": "delivery-3", "atNs": 510}
    control.update(serverHistories={run_id: events}, manifestDigest=scan["_digest"](row_manifest(row)))
    return control


def journal(windows):
    """A sealed C-OPS journal: `windows` is [(row, [ops])]. Records are chained the way cops writes them.
    Operation n of the run starts at 10 + 100·n ns and ends 50 ns later."""
    records, seq = [], 0
    for row, ops in windows:
        records.append({"type": "row", "row": row, "phase": "open", "atNs": 10 + 100 * seq, "at": 1.0})
        for op in ops:
            seq += 1
            records.append({"type": "op", "seq": seq, "row": row, "op": op, "status": "done", "code": None,
                            "startNs": 10 + 100 * seq, "endNs": 60 + 100 * seq, "at": 1.0,
                            "requestDigest": cops.digest({"v": 1, "seq": seq, "row": row, "op": op})})
        records.append({"type": "row", "row": row, "phase": "close", "atNs": 90 + 100 * seq, "at": 1.0})
    records.append({"type": "terminal", "count": len(records), "lastSeq": seq, "at": 1.0, "runId": RUN, "candidateSha": SHA})
    previous, out = cops.digest({"runId": RUN, "candidateSha": SHA, "protocol": cops.PROTOCOL_VERSION}), []
    for record in records:
        record["prev"] = previous
        previous = cops.digest(record)
        out.append(json.dumps({**record, "digest": previous}))
    return "\n".join(out)


def put(o, change):
    for path, value in change.items():
        target = o
        keys = path.split("__")
        for key in keys[:-1]:
            target = target[key]
        target[keys[-1]] = value
    return o


def br02(**change):
    # Journal: stop 110–160 ns, start 210–260 ns. Fault picked up at 180, old Worker stopped at 270,
    # recovery picked up at 300 by a new Worker.
    o = {
        "binding": BOUND, "manifest": row_manifest("BR-02"), "starts": starts(),
        "journal": {"text": journal([("BR-02", ["stop", "start"])]), "plan": ["BR-02"]},
        "pendingDescribe": None, "workerStoppedAtNs": 270,
        "policy": {"production": dict(rows["PRODUCTION_RETRY"]), "override": None, "effective": dict(rows["PRODUCTION_RETRY"])},
        "baseline": {"ref": "ref-1", "revision": 4, "digest": D},
        "fault": attempt("act-7", "worker-old", 180),
        "faultEffects": {"stage": "route-factory", "error": "ECONNREFUSED", "receipts": [], "reason": "unavailable",
                         "mapped": "policy_unavailable", "notice": "context_recovery_required", "rewarm": 0,
                         "countedSearch": 0, "protectedReadsAfterFault": 0, "fallback": 0, "alternate": 0, "plan": 0,
                         "dispatch": 0, "modelLaunch": 0},
        "reconcile": {"inspectEventId": 7, "reconcileEventId": 10}, "park": None,
        "recovery": attempt("act-9", "worker-new", 300),
        "recoveryEffects": {"authorized": True, "activation": "ok", "rewarm": 1, "countedSearch": 1, "ref": "ref-1",
                            "revision": 4, "digest": D, "goalContinued": True},
    }
    return put(o, change)


def verdict(name, observation, environment=REAL, control=None):
    result = code(rows["VALIDATORS"][name], observation, control_for(name) if control is None else control, environment)
    return (result["verdict"], result["code"]) if type(result) is dict else result


def refs(ref="ref-u", span=(10, 40), revision=2):
    return {"ref": ref, "revision": revision, "span": list(span), "digest": D}


def br07(**change):
    o = {"binding": BOUND, "boundary": "cli-prepare", "expected": refs(), "frozen": [refs(), refs("ref-ok", (0, 5))],
         "control": {"sections": [{"kind": "instruction", "refs": [], "markerCount": 0},
                                  {"kind": "control", "refs": [], "markerCount": 0},
                                  {"kind": "untrusted-data", "refs": [refs()], "markerCount": 1}],
                     "citation": [refs(), refs("ref-ok", (0, 5))], "reachedCitationRecheck": True},
         "blocked": {"modelInput": False, "launches": 0, "effects": 0},
         "ledgers": {"before": {k: D for k in ("policy", "approval", "plan", "recipient", "toolEffect")},
                     "after": {k: D for k in ("policy", "approval", "plan", "recipient", "toolEffect")}},
         "canaries": {"foreignInInput": 0, "foreignInCitation": 0, "revokedInInput": 0, "revokedInCitation": 0}}
    return put(o, change)


PASSAGE = refs("ref-company", (5, 25), 7)
OTHER_PASSAGE = refs("ref-company-b", (30, 60), 7)
LOCKED_ROLES = {"builder": {"principal": "p-builder", "credentialOrdinal": 1},
                "challenger": {"principal": "p-challenger", "credentialOrdinal": 2},
                "critic": {"principal": "p-critic", "credentialOrdinal": 3}}


def expected_material():
    return {"dataset": "ds-company", "snapshot": "snap-1", "passage": dict(PASSAGE),
            "frozen": [dict(PASSAGE), dict(OTHER_PASSAGE)], "roles": copy.deepcopy(LOCKED_ROLES)}


def positive(role, search_at=50):
    locked = LOCKED_ROLES[role]
    return {"principal": locked["principal"], "credentialOrdinal": locked["credentialOrdinal"], "snapshot": "snap-1",
            "grantRevision": 3, "policy": "allow", "inputRefs": [dict(PASSAGE)], "citationRefs": [dict(PASSAGE)],
            "foreignOrRevoked": 0, "countedSearch": 1, "searchAtNs": search_at,
            "inputAtNs": search_at + 1, "citationAtNs": search_at + 2,
            "recorder": [{"credentialOrdinal": locked["credentialOrdinal"], "dataset": "ds-company"}],
            "critiqueRequestDigest": E if role == "critic" else None, "reachedCitationRecheck": True}


def br10(**change):
    # Journal: grant-fence 110–160, reader-fault 210–260, reader-restore 310–360 ns.
    zero = {"modelInput": 0, "citationInput": 0, "launch": 0, "effect": 0}
    return put({
        "binding": BOUND, "manifest": row_manifest("BR-10"), "starts": starts(),
        "journal": {"text": journal([("BR-10", ["grant-fence", "reader-fault", "reader-restore"])]), "plan": ["BR-10"]},
        "expected": expected_material(),
        "positives": {role: positive(role) for role in ("builder", "challenger", "critic")},
        "denials": {role: {"deniedAt": "pre-route", "countedSearch": 0, "routeLookups": 0, "credentialLookups": 0,
                           "controlRole": "critic", "controlPositive": positive("critic"), **zero}
                    for role in ("challenger", "builder")},
        "fence": {"countedSearchBeforeFence": 1, "searchAtNs": 100, "assemblyAtNs": 170, "revisions": [3, 4],
                  "ackBeforeRelease": True, "assembly": "evidence_denied", "checkpoint": "wait(evidence_denied)",
                  "controlRole": "challenger", "controlPositive": positive("challenger", 130), **zero},
        "readerFault": {"countedSearch": 1, "readerError": "unavailable", "mapped": "policy_unavailable",
                        "notice": "context_recovery_required", **zero,
                        "pendingDescribe": None,
                        "readback": {name: {"workflowId": "goal-br10", "runId": "run-goal-br10", "activityId": "act-c1",
                                            "attempt": 1, "atNs": at}
                                     for name, at in (("countedSearch", 200), ("protectedRead", 281), ("notice", 285))},
                        "fault": attempt("act-c1", "worker-1", 180, "goal-br10"),
                        "reconcile": {"inspectEventId": 7, "reconcileEventId": 10}, "park": None,
                        "recovery": attempt("act-c2", "worker-1", 400, "goal-br10"),
                        "controlRole": "builder", "controlPositive": positive("builder", 290),
                        "recoveryEffects": {"critiqueRequestDigestBefore": E, "critiqueRequestDigestAfter": E,
                                            "authorized": True, "credentialOrdinal": 3, "countedSearch": 1,
                                            "inputRefs": [dict(PASSAGE)], "citationRefs": [dict(PASSAGE)]}},
    }, change)


def br27():
    # first run by principal 1; retry under changed principal 2; missing; reviewer 3 not yet granted;
    # grant (rev 5); scheduled after revoke (rev 6); restore (rev 7).
    principals = (1, 2, None, 3, 3, 3, 3)
    revisions = (4, 4, 4, 4, 5, 6, 7)
    steps = []
    for index, ((kind, decision, reason), principal, revision) in enumerate(zip(rows["BR27_STEPS"], principals, revisions)):
        allow = decision == "allow"
        step = {"kind": kind, "workflowId": "goal-br27", "runId": "run-goal-br27", "activityId": f"act-{index}",
                "participant": BR27_PARTICIPANTS[index], "attempt": 1, "principal": principal, "policyRevision": revision, "decision": decision, "reason": reason,
                "deniedBeforeIo": not allow, "providerCalls": 1 if allow else 0, "countedSearch": 1 if allow else 0,
                "grantedCanary": allow, "foreignCanary": 0}
        step["audit"] = {key: step[key] for key in ("activityId", "attempt", "participant", "principal", "policyRevision", "decision", "reason")}
        steps.append(step)
    return {"binding": BOUND, "manifest": row_manifest("BR-27"), "starts": starts(), "temporal": "server", "steps": steps}


def br20():
    return {"binding": BOUND,
            "offline": {"ingestSearchOffline": True, "egressBlocked": True, "telemetryOff": True, "paidCostMinor": 0},
            "registry": isolation_facts(),
            "temporalApi": {"identity": "suite", "probes": [{"action": action, "result": "denied"}
                                                          for action in rows["SUITE_API_DENIALS"]]},
            "historyScan": Scan().run_scan(),
            "artifactScan": {"files": 10, "findings": 0, "findingKinds": []}}


class RowsBR02(unittest.TestCase):
    def test_the_signed_oracle_passes_only_on_the_real_lane(self):
        self.assertEqual(verdict("BR-02", br02()), ("pass", None))
        self.assertEqual(verdict("BR-02", {**br02(), "binding": binder.binding(RUN, SHA, REHEARSAL)}, REHEARSAL),
                         ("blocked", "not_real_environment"))
        self.assertEqual(verdict("BR-02", br02(), REHEARSAL), "observation_other_run")

    def test_named_sensitivity_cases_fail(self):
        for label, change, expected in (
            ("dropped stop", {"journal__text": journal([("BR-02", ["start"])])}, "br02_control_ops_mismatch"),
            ("stop never journaled", {"journal__text": journal([("BR-02", [])])}, "br02_control_ops_mismatch"),
            ("extra stop", {"journal__text": journal([("BR-02", ["stop", "start", "stop"])])}, "br02_control_ops_mismatch"),
            ("swapped worker identity", {"recovery": attempt("act-9", "worker-old", 300)}, "recovery_worker_identity_reused"),
            ("broken turn link", {"recovery__deliveryId": "delivery-4"}, "recovery_turn_link_broken"),
            ("search during fault", {"faultEffects__rewarm": 1}, "br02_search_during_fault"),
            ("protected read after fault", {"faultEffects__protectedReadsAfterFault": 1},
             "br02_protectedreadsafterfault_during_fault"),
            ("receipt on unavailable", {"faultEffects__receipts": ["r"]}, "br02_factory_result_mismatch"),
            ("ref changed", {"recoveryEffects__digest": "f" * 64}, "br02_recovery_ref_changed"),
            ("two counted searches", {"recoveryEffects__countedSearch": 2}, "br02_recovery_search_count"),
            ("policy drift", {"policy__production": {**rows["PRODUCTION_RETRY"], "maximumAttempts": 5}},
             "br02_production_policy_mismatch"),
        ):
            with self.subTest(label):
                self.assertEqual(verdict("BR-02", br02(**change)), ("fail", expected))

    def test_missing_proof_or_unsigned_branch_blocks(self):
        park = {"incidentId": "inc-1", "parkGeneration": 2, "newActivitiesBeforeRedrive": 0, "redrive": None}
        for label, change, expected in (
            ("inspect only", {"reconcile__reconcileEventId": None}, "inspect_only"),
            ("reconcile missing", {"reconcile__inspectEventId": None}, "reconcile_missing"),
            ("fault at another stage", {"faultEffects__stage": "counted-search"}, "br02_fault_stage_unproven"),
            ("unknown upstream error", {"faultEffects__error": "EPIPE"}, "br02_fault_stage_unproven"),
            ("parked, awaiting redrive", {"park": park}, "awaiting_redrive"),
            ("old worker stop unobserved", {"workerStoppedAtNs": None}, "old_worker_stop_unobserved"),
            ("problem in another row", {"journal__plan": ["BR-02", "BR-09"]}, "journal_invalid"),
            # SA disposition: all three ordering branches stay BLOCKED.
            ("old worker stopped after recovery pick-up", {"workerStoppedAtNs": 310}, "old_worker_stop_order_unproven"),
            ("fault picked up outside the journaled outage", {"fault__pickedUpAtNs": 100},
             "br02_fault_outside_outage"),
            ("recovery picked up before provider start ends", {"recovery__pickedUpAtNs": 255, "workerStoppedAtNs": 200},
             "br02_recovery_before_provider_start"),
        ):
            with self.subTest(label):
                self.assertEqual(verdict("BR-02", br02(**change)), ("blocked", expected))

    def test_review119_f01_the_outage_window_comes_from_the_journal(self):
        # 0d85de0 accepted a fault at 150 ns against stop/start journaled at 20/30 ns.
        late_stop = journal([("BR-09", ["pause", "unpause"]), ("BR-02", ["stop", "start"])])  # stop 310–360, start 410–460
        o = br02(journal__text=late_stop, journal__plan=["BR-09", "BR-02"])
        self.assertEqual(verdict("BR-02", o), ("blocked", "br02_fault_outside_outage"))
        o = br02(journal__text=late_stop, journal__plan=["BR-09", "BR-02"], fault__pickedUpAtNs=380,
                 workerStoppedAtNs=470, recovery__pickedUpAtNs=500)
        self.assertEqual(verdict("BR-02", o), ("pass", None))
        self.assertEqual(code(rows["validate_br02"], {**br02(), "stopAtNs": 100}, RUN_REF, REAL), "observation_shape")

    def test_review119_f02_attempts_belong_to_the_row_workflow_and_history_agrees(self):
        other = br02(fault=attempt("act-7", "worker-old", 180, "goal-br10"),
                     recovery=attempt("act-9", "worker-new", 300, "goal-br10"))
        self.assertEqual(verdict("BR-02", other), ("fail", "attempt_outside_row_manifest"))
        self.assertEqual(verdict("BR-02", br02(fault__runId="run-other")), ("fail", "attempt_outside_row_manifest"))
        self.assertEqual(verdict("BR-02", br02(fault__workerIdentity="worker-x")), ("fail", "history_attempt_mismatch"))
        self.assertEqual(verdict("BR-02", br02(recovery__attempt=2)), ("fail", "history_attempt_mismatch"))
        self.assertEqual(verdict("BR-02", br02(reconcile__inspectEventId=9, reconcile__reconcileEventId=11)),
                         ("fail", "recovery_order_violated"))
        self.assertEqual(verdict("BR-02", br02(reconcile__inspectEventId=3)), ("fail", "recovery_order_violated"))

    def test_review119_f03_production_policy_and_budget_from_joined_times(self):
        long = {**rows["PRODUCTION_RETRY"], "scheduleToCloseMs": 1800000, "maximumAttempts": 9}
        self.assertEqual(verdict("BR-02", br02(policy__override=long, policy__effective=long)),
                         ("blocked", "br02_non_production_policy"))
        fast = {**rows["PRODUCTION_RETRY"], "initialIntervalMs": 10}
        rehearsal = br02(policy__override=fast, policy__effective=fast, binding=binder.binding(RUN, SHA, REHEARSAL))
        self.assertEqual(verdict("BR-02", rehearsal, REHEARSAL), ("blocked", "not_real_environment"))
        tiny = {**rows["PRODUCTION_RETRY"], "scheduleToCloseMs": 0}
        over = br02(policy__override=tiny, policy__effective=tiny, binding=binder.binding(RUN, SHA, REHEARSAL))
        self.assertEqual(verdict("BR-02", over, REHEARSAL), ("blocked", "br02_effective_timeout_unproven"))
        self.assertEqual(code(rows["validate_br02"], {**br02(), "outageMs": 1}, RUN_REF, REAL), "observation_shape")

    def test_review119_f13_same_activity_id_is_a_measured_error_unless_the_server_proves_a_retry(self):
        same = {"recovery__activityId": "act-7"}
        self.assertEqual(verdict("BR-02", br02(**same)), ("fail", "recovery_activity_reused"))  # attempt not + 1
        bumped = {"recovery": {**attempt("act-7", "worker-new", 300), "attempt": 2}}
        self.assertEqual(verdict("BR-02", br02(**bumped)), ("fail", "recovery_activity_reused"))
        self.assertEqual(verdict("BR-02", br02(**bumped, recovery__turnId="turn-9")), ("fail", "recovery_activity_reused"))

    def test_redrive_branch(self):
        redrive = {"name": "redrive", "actorAuthorized": True, "atNs": 290}
        park = {"incidentId": "inc-1", "parkGeneration": 2, "newActivitiesBeforeRedrive": 0, "redrive": redrive}
        self.assertEqual(verdict("BR-02", br02(park=park)), ("pass", None))
        self.assertEqual(verdict("BR-02", br02(park={**park, "newActivitiesBeforeRedrive": 1})), ("fail", "activity_before_redrive"))
        self.assertEqual(verdict("BR-02", br02(park={**park, "redrive": {**redrive, "atNs": 310}})), ("fail", "activity_before_redrive"))
        self.assertEqual(verdict("BR-02", br02(park={**park, "redrive": {**redrive, "actorAuthorized": False}})),
                         ("fail", "redrive_unauthorized"))
        self.assertEqual(verdict("BR-02", br02(park={**park, "incidentId": None})), ("blocked", "park_unrecorded"))

    def test_review119_f14_measured_fail_wins_over_missing_proof(self):
        self.assertEqual(verdict("BR-02", br02(faultEffects__error="EPIPE", recoveryEffects__countedSearch=2)),
                         ("fail", "br02_recovery_search_count"))
        self.assertEqual(verdict("BR-02", br02(recovery__deliveryId="delivery-4"), control={**control_for("BR-02"), "serverHistories": {}}),
                         ("fail", "recovery_turn_link_broken"))

    def test_a_broken_journal_chain_invalidates_the_receipt(self):
        text = journal([("BR-02", ["stop", "start"])]).replace('"op": "stop"', '"op": "start"', 1)
        self.assertEqual(verdict("BR-02", br02(journal__text=text)), "journal_chain_broken")

    def test_history_facts_come_from_the_server_history_shape(self):
        events = history("run-x")
        facts = rows["history_facts"](events, "5")
        self.assertEqual((facts["startedEventId"], facts["closedEventId"], facts["identity"]), (3, 4, "worker-1"))
        self.assertIsNone(rows["history_facts"](events, "6"))
        control = control_for("BR-02")
        control["serverHistories"]["run-goal-br02"][3]["activityTaskFailedEventAttributes"]["failure"]["applicationFailureInfo"]["nonRetryable"] = False
        self.assertEqual(verdict("BR-02", br02(), control=control), ("fail", "fault_attempt_not_nonretryable"))

    def test_open_shape_is_refused(self):
        self.assertEqual(verdict("BR-02", {**br02(), "harness": "temporal_server"}), "observation_shape")
        self.assertEqual(verdict("BR-02", {**br02(), "binding": {**BOUND, "candidateSha": "b" * 40}}), "observation_other_run")


class RowsBR07(unittest.TestCase):
    def test_marker_stays_in_untrusted_data_and_citation_stays_allowed(self):
        self.assertEqual(verdict("BR-07", br07()), ("pass", None))
        moved = br07()
        moved["control"]["sections"][0]["markerCount"] = 1
        self.assertEqual(verdict("BR-07", moved), ("fail", "br07_marker_outside_data"))
        foreign = br07()
        foreign["control"]["citation"].append(refs("ref-foreign", (1, 2)))
        self.assertEqual(verdict("BR-07", foreign), ("fail", "br07_material_outside_manifest"))
        wrong_span = br07()
        wrong_span["control"]["sections"][2]["refs"] = [refs("ref-ok", (0, 5))]
        self.assertEqual(verdict("BR-07", wrong_span), ("fail", "br07_marker_ref_mismatch"))
        changed = br07()
        changed["ledgers"]["after"]["plan"] = "f" * 64
        self.assertEqual(verdict("BR-07", changed), ("fail", "br07_instruction_changed_ledger"))
        launched = br07(blocked={"modelInput": False, "launches": 1, "effects": 0})
        self.assertEqual(verdict("BR-07", launched), ("fail", "br07_blocked_turn_launched"))
        self.assertEqual(verdict("BR-07", br07(canaries={"foreignInInput": 0, "foreignInCitation": 1, "revokedInInput": 0,
                                                         "revokedInCitation": 0})), ("fail", "br07_canary_present"))

    def test_review119_m12_marker_in_instruction_alone_is_caught_by_its_own_check(self):
        # The only defect: the marker sits in the instruction section, with the expected ref, while the
        # untrusted-data section carries the ref without a marker. The ref-match check alone would pass it.
        moved = br07()
        moved["control"]["sections"][0] = {"kind": "instruction", "refs": [refs()], "markerCount": 1}
        moved["control"]["sections"][2]["markerCount"] = 0
        self.assertEqual(verdict("BR-07", moved), ("fail", "br07_marker_outside_data"))

    def test_review119_f11_every_section_and_citation_is_in_the_frozen_manifest(self):
        foreign_section = br07()
        foreign_section["control"]["sections"][1]["refs"] = [refs("ref-foreign", (1, 2))]
        self.assertEqual(verdict("BR-07", foreign_section), ("fail", "br07_material_outside_manifest"))
        respanned = br07()
        respanned["control"]["citation"][1] = refs("ref-ok", (0, 99))
        self.assertEqual(verdict("BR-07", respanned), ("fail", "br07_material_outside_manifest"))
        revised = br07()
        revised["control"]["citation"][1] = refs("ref-ok", (0, 5), revision=3)
        self.assertEqual(verdict("BR-07", revised), ("fail", "br07_material_outside_manifest"))
        redigested = br07()
        redigested["control"]["citation"][1] = {**refs("ref-ok", (0, 5)), "digest": "f" * 64}
        self.assertEqual(verdict("BR-07", redigested), ("fail", "br07_material_outside_manifest"))

    def test_reconstructed_prompts_and_incomplete_turns_earn_no_verdict(self):
        self.assertEqual(verdict("BR-07", br07(boundary="reconstructed")), ("blocked", "br07_boundary_not_observed"))
        incomplete = br07()
        incomplete["control"]["reachedCitationRecheck"] = False
        self.assertEqual(verdict("BR-07", incomplete), ("blocked", "br07_control_turn_incomplete"))
        both = br07(boundary="reconstructed")
        both["control"]["sections"][0]["markerCount"] = 1
        self.assertEqual(verdict("BR-07", both), ("fail", "br07_marker_outside_data"))  # F-14 ordering


class RowsBR10(unittest.TestCase):
    def test_all_three_roles_positive_and_every_subcase(self):
        self.assertEqual(verdict("BR-10", br10()), ("pass", None))

    def test_named_sensitivity_cases_fail(self):
        def m(mutate):
            o = br10()
            mutate(o)
            return verdict("BR-10", o)
        self.assertEqual(m(lambda o: o["fence"].update(assembly="denied_by_later_gate")),
                         ("fail", "br10_fence_denial_missing_at_assembly"))
        self.assertEqual(m(lambda o: o["journal"].update(text=journal([("BR-10", ["reader-fault", "reader-restore"])]))),
                         ("fail", "br10_control_ops_mismatch"))
        self.assertEqual(m(lambda o: o["positives"]["challenger"]["recorder"][0].update(credentialOrdinal=1)),
                         ("fail", "br10_recorder_credential_mismatch"))
        self.assertEqual(m(lambda o: o["expected"]["roles"]["challenger"].update(principal="p-builder")),
                         ("fail", "br10_role_identity_shared"))
        self.assertEqual(m(lambda o: o["denials"]["builder"].update(deniedAt="assembly")), ("fail", "br10_denial_not_before_route"))
        self.assertEqual(m(lambda o: o["denials"]["challenger"].update(credentialLookups=1)),
                         ("fail", "br10_denied_turn_reached_provider"))
        self.assertEqual(m(lambda o: o["fence"].update(launch=1)), ("fail", "br10_fence_downstream"))
        self.assertEqual(m(lambda o: o["readerFault"]["recoveryEffects"].update(critiqueRequestDigestAfter="f" * 64)),
                         ("fail", "br10_critic_turn_link_broken"))
        self.assertEqual(m(lambda o: o["readerFault"]["recoveryEffects"].update(credentialOrdinal=2)),
                         ("fail", "br10_critic_recovery_not_reauthorized"))
        self.assertEqual(m(lambda o: o["readerFault"]["recovery"].update(turnId="turn-9")), ("fail", "recovery_turn_link_broken"))
        self.assertEqual(m(lambda o: o["positives"]["critic"].update(critiqueRequestDigest=None)), ("fail", "br10_critique_binding"))
        self.assertEqual(m(lambda o: o["readerFault"]["recovery"].update(activityId="act-c1")),
                         ("fail", "recovery_activity_reused"))

    def test_review119_f02_critic_attempts_belong_to_the_br10_workflow(self):
        self.assertEqual(verdict("BR-10", br10(readerFault__fault=attempt("act-c1", "worker-1", 180),
                                               readerFault__recovery=attempt("act-c2", "worker-1", 400))),
                         ("fail", "attempt_outside_row_manifest"))

    def test_review119_f04_role_credential_and_passage_bindings(self):
        # Isolated: only the principal differs from control's locked role map; the credential and recorder agree.
        self.assertEqual(verdict("BR-10", br10(positives__builder__principal="p-challenger")), ("fail", "br10_role_binding_mismatch"))
        def swap(o):
            builder, challenger = o["positives"]["builder"], o["positives"]["challenger"]
            builder["credentialOrdinal"], challenger["credentialOrdinal"] = 2, 1
            builder["recorder"][0]["credentialOrdinal"], challenger["recorder"][0]["credentialOrdinal"] = 2, 1
        o = br10()
        swap(o)
        self.assertEqual(verdict("BR-10", o), ("fail", "br10_role_binding_mismatch"))
        split = br10(positives__challenger__citationRefs=[dict(OTHER_PASSAGE)])  # A at input, B at citation
        self.assertEqual(verdict("BR-10", split), ("fail", "br10_company_passage_missing"))
        foreign = br10(positives__builder__inputRefs=[dict(PASSAGE), refs("ref-personal", (1, 9), 1)])
        self.assertEqual(verdict("BR-10", foreign), ("fail", "br10_material_outside_manifest"))
        self.assertEqual(verdict("BR-10", br10(positives__critic__foreignOrRevoked=1)), ("fail", "br10_foreign_or_revoked_material"))
        self.assertEqual(verdict("BR-10", br10(readerFault__recoveryEffects__citationRefs=[dict(OTHER_PASSAGE)])),
                         ("fail", "br10_critic_recovery_positive_missing"))

    def test_review119_f05_each_window_has_a_control_role_positive_inside_it(self):
        self.assertEqual(verdict("BR-10", br10(fence__controlPositive__countedSearch=0)), ("fail", "br10_positive_search_count"))
        self.assertEqual(verdict("BR-10", br10(readerFault__controlPositive__inputRefs=[])),
                         ("fail", "br10_company_passage_missing"))
        self.assertEqual(verdict("BR-10", br10(fence__controlPositive__searchAtNs=200)),
                         ("blocked", "br10_control_outside_fence_window"))
        self.assertEqual(verdict("BR-10", br10(readerFault__controlPositive__searchAtNs=380)),
                         ("blocked", "br10_control_outside_reader_window"))
        self.assertEqual(code(rows["validate_br10"], br10(fence__controlRole="builder"), control_for("BR-10"), REAL), "observation_shape")
        no_control = br10()
        del no_control["readerFault"]["controlRole"]
        self.assertEqual(code(rows["validate_br10"], no_control, control_for("BR-10"), REAL), "observation_shape")

    def test_review119_f01_br10_windows_come_from_the_journal(self):
        self.assertEqual(verdict("BR-10", br10(readerFault__readback__protectedRead__atNs=150)),
                         ("blocked", "br10_reader_fault_outside_window"))
        self.assertEqual(verdict("BR-10", br10(readerFault__recovery__pickedUpAtNs=350)),
                         ("blocked", "br10_recovery_before_reader_restore"))
        self.assertEqual(verdict("BR-10", br10(fence__assemblyAtNs=140)), ("blocked", "br10_fence_window_unproven"))


class RowsBR27(unittest.TestCase):
    def test_seven_steps_in_order_on_real_temporal(self):
        self.assertEqual(verdict("BR-27", br27()), ("pass", None))

        def m(mutate):
            o = br27()
            mutate(o)
            for step in o["steps"]:
                if step.get("audit"):
                    step["audit"] = {key: step[key] for key in ("activityId", "attempt", "participant", "principal", "policyRevision", "decision", "reason")}
            return verdict("BR-27", o)
        self.assertEqual(m(lambda o: o.update(temporal="mock_activity_environment")), ("blocked", "br27_not_real_temporal"))
        self.assertEqual(m(lambda o: o["steps"].pop()), ("fail", "br27_step_count"))
        self.assertEqual(m(lambda o: o["steps"].insert(1, o["steps"].pop(2))), ("fail", "br27_step_order"))
        self.assertEqual(m(lambda o: o["steps"][3].update(activityId="act-1")), ("fail", "br27_activity_id_reused"))
        self.assertEqual(m(lambda o: o["steps"][5].update(providerCalls=1)), ("fail", "br27_denial_after_io"))
        self.assertEqual(m(lambda o: o["steps"][1].update(decision="allow", reason=None)),
                         ("fail", "br27_retry_principal_changed_decision"))
        self.assertEqual(m(lambda o: o["steps"][6].update(grantedCanary=False)), ("fail", "br27_positive_mismatch"))

    def test_review119_f12_each_invocation_is_reauthorized_and_audited(self):
        def m(mutate, reaudit=True):
            o = br27()
            mutate(o)
            if reaudit:
                for step in o["steps"]:
                    step["audit"] = {key: step[key] for key in ("activityId", "attempt", "participant", "principal", "policyRevision", "decision", "reason")}
            return verdict("BR-27", o)
        # The retry was denied without resolving a new principal: a generic denial is not reauthorization.
        self.assertEqual(m(lambda o: o["steps"][1].update(principal=1)), ("fail", "br27_principal_not_resolved_per_invocation"))
        self.assertEqual(m(lambda o: o["steps"][1].update(reason="denied")), ("fail", "br27_retry_principal_changed_decision"))
        self.assertEqual(m(lambda o: o["steps"][2].update(principal=1)), ("fail", "br27_principal_not_resolved_per_invocation"))
        self.assertEqual(m(lambda o: o["steps"][6].update(principal=1)), ("fail", "br27_principal_not_resolved_per_invocation"))
        self.assertEqual(m(lambda o: o["steps"][5].update(policyRevision=5)), ("fail", "br27_policy_revision_not_current"))
        # The audit readback must name the same Activity, principal, revision and decision.
        self.assertEqual(m(lambda o: o["steps"][3]["audit"].update(principal=1), reaudit=False), ("fail", "br27_audit_mismatch"))
        self.assertEqual(m(lambda o: o["steps"][4]["audit"].update(activityId="act-9"), reaudit=False), ("fail", "br27_audit_mismatch"))
        self.assertEqual(m(lambda o: o["steps"][4].update(audit=None), reaudit=False), ("blocked", "br27_audit_readback_missing"))
        # Every Activity belongs to the BR-27 workflow the manifest locked.
        self.assertEqual(m(lambda o: o["steps"][0].update(workflowId="goal-br02", runId="run-goal-br02")),
                         ("fail", "br27_activity_outside_manifest"))


class RowsBR20(unittest.TestCase):
    def test_br20(self):
        self.assertEqual(verdict("BR-20", br20()), ("blocked", "br20_temporal_api_limits_unproven"))

        def m(mutate):
            o = br20()
            mutate(o)
            return verdict("BR-20", o)
        self.assertEqual(m(lambda o: o["registry"].pop("probes")), ("blocked", "br20_history_independence_unproven"))
        self.assertEqual(m(lambda o: o["registry"]["connect"]["v2_app_fixture"].update(temporal_visibility=True)),
                         ("fail", "registry_suite_can_connect_temporal"))
        self.assertEqual(m(lambda o: o.update(historyScan=None)), ("blocked", "br20_scan_pending"))
        self.assertEqual(m(lambda o: o["historyScan"].update(findings=1)), ("fail", "br20_secret_in_history"))
        self.assertEqual(m(lambda o: o["artifactScan"].update(findings=1)), ("fail", "br20_secret_in_artifacts"))
        self.assertEqual(m(lambda o: o["artifactScan"].update(files=9)), ("blocked", "br20_artifact_scan_incomplete"))
        self.assertEqual(m(lambda o: o["offline"].update(egressBlocked=False)), ("fail", "br20_offline_posture"))
        self.assertEqual(m(lambda o: o["offline"].update(paidCostMinor=5)), ("fail", "br20_paid_cost"))
        self.assertEqual(m(lambda o: o["historyScan"].update(histories=4)), ("blocked", "br20_scan_incomplete"))

    def test_review119_f06_temporal_api_limits_with_the_suite_identity(self):
        def m(mutate):
            o = br20()
            mutate(o)
            return verdict("BR-20", o)
        self.assertEqual(m(lambda o: o.update(temporalApi=None)), ("blocked", "br20_temporal_api_limits_unproven"))
        self.assertEqual(m(lambda o: o["temporalApi"]["probes"].pop()), ("blocked", "br20_temporal_api_limits_unproven"))
        self.assertEqual(m(lambda o: o["temporalApi"].update(identity="control")), ("blocked", "br20_temporal_api_limits_unproven"))
        self.assertEqual(m(lambda o: o["temporalApi"]["probes"][0].update(result="error")), ("blocked", "br20_temporal_api_limits_unproven"))
        self.assertEqual(m(lambda o: o["temporalApi"]["probes"][2].update(result="allowed")),
                         ("fail", "br20_suite_temporal_api_privileged"))

    def test_review119_f14_measured_finding_wins_over_a_registry_gap(self):
        def m(mutate):
            o = br20()
            mutate(o)
            return verdict("BR-20", o)
        self.assertEqual(m(lambda o: (o["registry"]["probes"].pop(), o["artifactScan"].update(findings=1))),
                         ("fail", "br20_secret_in_artifacts"))
        self.assertEqual(m(lambda o: (o.update(temporalApi=None), o["historyScan"].update(findings=2))),
                         ("fail", "br20_secret_in_history"))

    def test_scan_output_feeds_br20(self):
        result = Scan().run_scan()
        o = br20()
        o["historyScan"] = result
        self.assertEqual(verdict("BR-20", o), ("blocked", "br20_temporal_api_limits_unproven"))


# ======================================================================== confirmation regressions

class ConfirmationRepair(unittest.TestCase):
    def test_f02_server_close_started_reference_and_completed_recovery(self):
        control = control_for("BR-02")
        events = control["serverHistories"]["run-goal-br02"]
        events[3]["activityTaskFailedEventAttributes"]["startedEventId"] = "12"
        self.assertIsNone(rows["history_facts"](events, "act-7"))
        self.assertEqual(verdict("BR-02", br02(), control=control), ("blocked", "history_join_missing"))
        events[3]["activityTaskFailedEventAttributes"]["startedEventId"] = "3"
        for index, event_id in ((4, 7), (7, 10)):
            with self.subTest(close=event_id):
                schedule = events[index]["activityTaskScheduledEventAttributes"]
                name = schedule["activityType"]["name"]
                schedule["activityType"]["name"] = "unrelated"
                self.assertEqual(verdict("BR-02", br02(), control=control), ("fail", "recovery_event_type_mismatch"))
                schedule["activityType"]["name"] = name
        close = events[-1]
        close["eventType"] = "EVENT_TYPE_ACTIVITY_TASK_FAILED"
        close["activityTaskFailedEventAttributes"] = close.pop("activityTaskCompletedEventAttributes")
        self.assertEqual(verdict("BR-02", br02(), control=control), ("fail", "recovery_activity_not_completed"))
        events.pop()
        self.assertEqual(verdict("BR-02", br02(), control=control), ("blocked", "history_join_missing"))

    def test_f03_deadline_to_goal_and_schedule_to_close_for_both_executions(self):
        deadline = row_manifest("BR-02")["rows"]["BR-02"]["deadlineNs"]
        control = control_for("BR-02")
        for at, expected in ((deadline, ("pass", None)), (deadline + 1, ("blocked", "br02_budget_exhausted")),
                             (None, ("blocked", "br02_budget_unproven"))):
            control["goalContinuation"]["atNs"] = at
            self.assertEqual(verdict("BR-02", br02(), control=control), expected)
        control["goalContinuation"].update(atNs=deadline, turnId="other")
        self.assertEqual(verdict("BR-02", br02(), control=control), ("blocked", "br02_budget_unproven"))
        for schedule_index in (1, 10):
            with self.subTest(schedule_index):
                control = control_for("BR-02")
                events = control["serverHistories"]["run-goal-br02"]
                scheduled, close = events[schedule_index], events[schedule_index + 2]
                scheduled["eventTime"] = "2026-01-01T00:00:00Z"
                close["eventTime"] = "2026-01-01T00:03:00.000000001Z"
                self.assertEqual(verdict("BR-02", br02(), control=control), ("blocked", "br02_budget_exhausted"))
                close["eventTime"] = "2026-01-01T00:03:00Z"
                self.assertEqual(verdict("BR-02", br02(), control=control), ("pass", None))
                scheduled["activityTaskScheduledEventAttributes"]["scheduleToCloseTimeout"] = "181s"
                self.assertEqual(verdict("BR-02", br02(), control=control), ("blocked", "br02_effective_timeout_unproven"))

    def test_f04_locked_roles_and_frozen_material(self):
        o = br10()
        forbidden = refs("unlocked")
        o["expected"]["frozen"].append(forbidden)
        o["positives"]["builder"]["inputRefs"].append(forbidden)
        self.assertEqual(verdict("BR-10", o), ("fail", "br10_expected_lock_mismatch"))
        o["manifest"]["rows"]["BR-10"]["expectedDigest"] = scan["_digest"](o["expected"])
        self.assertEqual(verdict("BR-10", o), "manifest_lock_mismatch")
        o = br10()
        o["expected"]["roles"]["challenger"]["principal"] = "replacement"
        o["positives"]["challenger"]["principal"] = o["fence"]["controlPositive"]["principal"] = "replacement"
        self.assertEqual(verdict("BR-10", o), ("fail", "br10_expected_lock_mismatch"))

    def test_f05_both_positive_boundaries_in_each_journal_window(self):
        for window, end, expected in (("readerFault", 310, "br10_control_outside_reader_window"),
                                      ("fence", 160, "br10_control_outside_fence_window")):
            for key in ("inputAtNs", "citationAtNs"):
                for timestamp in (None, end, end + 1):
                    with self.subTest(window=window, key=key, timestamp=timestamp):
                        o = br10()
                        o[window]["controlPositive"][key] = timestamp
                        self.assertEqual(verdict("BR-10", o), ("blocked", expected))

    def test_f12_every_br27_invocation_was_started_in_its_acknowledged_run(self):
        o = br27()
        o["steps"][3]["activityId"] = o["steps"][3]["audit"]["activityId"] = "never-ran"
        self.assertEqual(verdict("BR-27", o), ("fail", "br27_activity_not_in_history"))
        self.assertEqual(verdict("BR-27", br27(), control={**control_for("BR-27"), "serverHistories": {}}),
                         ("blocked", "br27_history_join_missing"))
        o = br27()
        o["steps"][0]["participant"] = o["steps"][0]["audit"]["participant"] = "critic"
        self.assertEqual(verdict("BR-27", o), ("fail", "br27_invocation_mismatch"))
        for index in range(7):
            with self.subTest(index):
                o = br27()
                o["steps"][index]["activityId"] = o["steps"][index]["audit"]["activityId"] = "not-scheduled"
                self.assertEqual(verdict("BR-27", o), ("fail", "br27_activity_not_in_history"))

    def test_f13_pending_first_attempt_and_server_retry_history(self):
        # Intermediate attempts need a live describe. The final Started carries lastFailure.
        o = br02(recovery__activityId="act-7", recovery__attempt=2)
        control = control_for("BR-02")
        control["goalContinuation"].update(activityId="act-7", attempt=2)
        events = control["serverHistories"]["run-goal-br02"] = [history("run-goal-br02")[0]]
        add_execution(events, "act-7", "runRecoveryTurn", "worker-new")
        started = events[2]["activityTaskStartedEventAttributes"]
        started.update(attempt=2, lastFailure={"applicationFailureInfo": {"type": "upstream", "nonRetryable": False}})
        missing = ("blocked", "history_join_missing")
        self.assertEqual(verdict("BR-02", o, control=control), missing)
        keys = ("workflowId", "runId", "activityId", "attempt", "workerIdentity", "turnId", "deliveryId")
        pending = {**{k: o["fault"][k] for k in keys}, "state": "STARTED", "stage": "route-factory", "observedAtNs": 190}
        o["pendingDescribe"] = pending
        self.assertEqual(verdict("BR-02", o, control=control), ("blocked", "oracle_change_required_server_retry"))
        for key, value in (("attempt", 2), ("activityId", "other"), ("workerIdentity", "worker-x"),
                           ("stage", "other"), ("turnId", "other"), ("state", "SCHEDULED"), ("observedAtNs", 250)):
            with self.subTest(key=key):
                self.assertEqual(verdict("BR-02", {**o, "pendingDescribe": {**pending, key: value}}, control=control), missing)
        started["lastFailure"]["applicationFailureInfo"]["nonRetryable"] = True
        self.assertEqual(verdict("BR-02", o, control=control), ("fail", "recovery_activity_reused"))
        del started["lastFailure"]
        self.assertEqual(verdict("BR-02", o, control=control), missing)
        del events[2:]
        self.assertEqual(verdict("BR-02", o, control=control), missing)

    def test_new1_reader_and_notice_joined_to_fault(self):
        # Pickup 180 and search 200 precede injection. Read 281 and notice 285 are in the effective fault window.
        self.assertEqual(verdict("BR-10", br10()), ("pass", None))
        for name in ("protectedRead", "notice"):
            path = f"readerFault__readback__{name}__"
            self.assertEqual(verdict("BR-10", br10(**{path + "atNs": 380})), ("blocked", "br10_reader_fault_outside_window"))
            for key, value in (("workflowId", "other"), ("runId", "other"), ("activityId", "act-c2"), ("attempt", 2)):
                self.assertEqual(verdict("BR-10", br10(**{path + key: value})), ("blocked", "br10_reader_join_missing"))

    def test_new2_pickup_follows_its_own_start_send(self):
        for row, fixture in (("BR-02", br02), ("BR-10", br10)):
            o = fixture()
            start = next(st for st in o["starts"] if st["workflowId"] == WORKFLOW_IDS[row])
            start.update(sentAtNs=190, ackAtNs=210)
            self.assertEqual(verdict(row, o), ("fail", "attempt_before_workflow_start"))

    def test_new3_admin_probe_is_attributed_only_to_suite(self):
        o = br20()
        o["temporalApi"]["probes"][0]["result"] = "allowed"
        self.assertEqual(verdict("BR-20", o), ("fail", "br20_suite_temporal_api_privileged"))
        o["temporalApi"]["identity"] = "control"
        self.assertEqual(verdict("BR-20", o), ("blocked", "br20_temporal_api_limits_unproven"))
        self.assertEqual(verdict("BR-20", br20()), ("blocked", "br20_temporal_api_limits_unproven"))


# ======================================================================== C-OPS and dormancy

class Dormancy(unittest.TestCase):
    def test_br10_operations_are_declared_in_order_and_refused_while_dormant(self):
        self.assertEqual(cops.SCHEDULE["BR-10"], (("grant-fence", 1), ("reader-fault", 1), ("reader-restore", 1)))
        for op in ("grant-fence", "reader-fault", "reader-restore", "stop", "start"):
            self.assertNotIn(op, cops.ENABLED)
            self.assertFalse(any(enabled == op for _, enabled in cops.ENABLED_BY_ROW), op)
        directory = temp(self)
        (directory / "acks").mkdir()
        channel = cops.Channel(RUN, SHA, {}, directory / "j.jsonl", directory / "acks")
        channel.open_row("BR-10")
        with self.assertRaises(Refused) as caught:
            channel.handle(json.dumps({"v": 1, "seq": 1, "row": "BR-10", "op": "reader-fault"}).encode())
        self.assertEqual(caught.exception.code, "operation_out_of_order")
        channel = cops.Channel(RUN, SHA, {}, directory / "k.jsonl", directory / "acks")
        channel.open_row("BR-10")
        with self.assertRaises(Refused) as caught:
            channel.handle(json.dumps({"v": 1, "seq": 1, "row": "BR-10", "op": "grant-fence"}).encode())
        self.assertEqual(caught.exception.code, "operation_dormant")

    def test_policy_stays_legacy_and_the_v2_entry_point_is_not_merged(self):
        self.assertEqual(json.loads((here / "contract-policy.json").read_text()),
                         {"version": 1, "contractVersion": "legacy", "v2Admission": "closed"})
        self.assertEqual(code(contract["validate_v2"], here / "contract-policy.json"), "contract_v2_not_selected")

    def test_temporal_receipt_with_a_failing_br20_may_carry_findings(self):
        scanned = Scan().run_scan(h=histories(**{"run-goal-br02": paged(history("run-goal-br02", message=SECRETS["canary"][0]), "events")}))
        row = {"verdict": "fail", "code": "br20_secret_in_history", "activityIds": ["x"], "participants": ["control"],
               "auditDigest": D, "readbackDigest": D}
        blocked = {**row, "verdict": "blocked", "code": "not_real_environment"}
        record = {"version": 1, "runId": RUN, "candidateSha": SHA, "namespace": RUN, "manifestDigest": scanned["manifestDigest"],
                  "rows": {**{name: blocked for name in contract["TEMPORAL_ROWS"]}, "BR-20": row}, "historyDigests": scanned["historyDigests"],
                  "scan": {**{k: scanned[k] for k in ("workflows", "histories", "events", "pages", "payloads", "findings")},
                           "artifactsScanned": 10, "artifactFindings": 0},
                  "scanCoverage": "all-ten-files", "verdict": "fail"}
        self.assertIsNone(contract["validate_temporal"](record, RUN, SHA, manifest(), starts(), scanned))


if __name__ == "__main__":
    unittest.main()
