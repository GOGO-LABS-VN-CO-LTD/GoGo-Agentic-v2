"""Offline regression tests for Gate 0. All host and Docker probes are stubbed."""
from concurrent.futures import ThreadPoolExecutor
import contextlib
import errno
import importlib.util
import io
from itertools import repeat
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("gate0", Path(__file__).with_name("gate0.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

RUN_ID = "a" * 32
CONTAINER_ID = "b" * 64
SAMPLE_OUTPUTS = {
    "vm_stat": "", "memory_pressure": "System-wide memory free percentage: 40%",
    "swap": "used = 100M", "docker_stats": "", "host_ps": "1024 2.00 /bin/ps\n",
    "host_df": "header\nmac 100000000 50000000 50000000 50% /\n",
    "guest": "/dev/root 100000000 50000000 50000000 50% /\nsome avg10=0.32 avg60=0.10 avg300=0.05\n",
    "iostat": "disk0\nKB/t xfrs MB\n16.0 100 1.50\n",
}
BASELINE_NOTE = "baseline without concurrent CI; CI interference not measured by phase a"


class ModelCacheTest(unittest.TestCase):
    mount = "/var/lib/docker/volumes/gogo-brain_models/_data"
    revision = "5c38ec7c405ec4b44b94cc5a9bb96e735b38267a"
    tokenizer = "hub/models--BAAI--bge-small-en-v1.5"
    weights = (
        "hub/models--fastino--gliner2.5-base-v1/snapshots/gliner/model.safetensors",
        "hub/models--Qdrant--bge-small-en-v1.5-onnx-Q/snapshots/onnx/model.onnx",
    )
    tokenizer_files = (
        f"{tokenizer}/snapshots/{revision}/tokenizer.json",
        f"{tokenizer}/snapshots/{revision}/tokenizer_config.json",
        f"{tokenizer}/refs/main",
    )

    def check_cache(self, files, ref=None):
        listing = "\n".join(f"{self.mount}/{file}" for file in files)
        outputs = {
            "Model cache volume missing": self.mount,
            "Cannot inspect local model cache": listing,
            "Cannot read local BAAI/bge-small-en-v1.5 tokenizer refs/main": ref or self.revision,
            "Model cache disk usage": "42 /models",
        }
        with patch.object(gate, "run", side_effect=lambda _args, label: outputs[label]):
            return gate.model_cache()

    def test_weights_without_tokenizer_are_blocked(self):
        with self.assertRaisesRegex(gate.Blocked, "BAAI/bge-small-en-v1.5 tokenizer"):
            self.check_cache(self.weights)

    def test_each_tokenizer_file_is_required(self):
        for missing in self.tokenizer_files:
            with self.subTest(missing=missing), self.assertRaisesRegex(gate.Blocked, Path(missing).name):
                self.check_cache(self.weights + tuple(file for file in self.tokenizer_files if file != missing))

    def test_tokenizer_ref_must_select_pinned_revision(self):
        with self.assertRaisesRegex(gate.Blocked, "refs/main"):
            self.check_cache(self.weights + self.tokenizer_files, ref="0" * 40)

    def test_complete_cache_reports_disk_usage(self):
        self.assertEqual(self.check_cache(self.weights + self.tokenizer_files), 42 * 1024)


class SamplerTest(unittest.TestCase):
    def test_full_container_id_matches_stats(self):
        def probe(args, _label):
            if "ps" in args:
                self.assertIn("--no-trunc", args)
                return CONTAINER_ID
            if args[3] == "inspect":
                self.assertEqual(args[-1], CONTAINER_ID)
                return (f"running false 123 10 /var/lib/docker/containers/{CONTAINER_ID}/{CONTAINER_ID}-json.log "
                        f"2000000000 {6 * gate.GiB} {6 * gate.GiB} 0 1 internal")
            if "network" in args:
                return "true"
            return "1024\n20 /data\n4 /logs\n"

        with patch.object(gate, "run", side_effect=probe):
            details = gate.footprint(1024, 2048, RUN_ID)
        stats = f"{CONTAINER_ID[:12]} 99.00%\n{CONTAINER_ID} 2.50%\n"
        self.assertEqual(gate.cognee_cpu(stats, details["cognee_id"]), 2.5)
        self.assertIsNone(gate.cognee_cpu(stats.splitlines()[0], details["cognee_id"]))

    def test_iostat_deltas_use_matching_disks(self):
        first = gate.iostat_totals("disk0 disk1\nKB/t xfrs MB KB/t xfrs MB\n16.0 100 1.50 3.0 50 2.00\n")
        second = gate.iostat_totals("disk1 disk0\nKB/t xfrs MB KB/t xfrs MB\n3.0 59 2.12 16.0 120 1.75\n")
        self.assertEqual(gate.disk_interval(first, second), {
            "disk0": {"transfers": 20, "mb": .25}, "disk1": {"transfers": 9, "mb": .12},
        })
        with self.assertRaisesRegex(gate.Blocked, "reset"):
            gate.disk_interval(second, first)
        with self.assertRaisesRegex(gate.Blocked, "inventory changed"):
            gate.disk_interval(first, {"disk1": second["disk1"]})

    def test_missing_container_is_allowed_only_before_readiness(self):
        outputs = SAMPLE_OUTPUTS.copy()
        with (patch.object(gate, "run", side_effect=lambda _args, label: outputs[label.split()[-1]]),
              patch.object(gate, "disk_writes", return_value={"1": 42}),
              patch.object(gate, "footprint", return_value={}), ThreadPoolExecutor() as pool):
            gate.snapshot(pool, {}, "b", True, budget=(0, 0, RUN_ID))
            for phase in "bcde":
                with self.subTest(phase=phase), self.assertRaisesRegex(gate.Blocked, "stopped after readiness"):
                    gate.snapshot(pool, {}, phase, False, budget=(0, 0, RUN_ID), require_cognee=True)
            outputs["guest"] = "some avg10=0.32 avg60=0.10 avg300=0.05\n"
            with self.assertRaisesRegex(gate.Blocked, "missing Colima disk free"):
                gate.snapshot(pool, {}, "b", False, budget=(0, 0, RUN_ID), require_cognee=True)


class BaselineTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.directory = root / "run"
        # The Owner's signed command, verbatim, resolved against the version-controlled registry.
        self.reference = "decisions-log 2026-11-21 BLK-G0-A"
        self.options = ["--baseline-workers", "0", "--owner-decision-ref", self.reference]
        self.worker_counts = iter(())
        self.enterContext(patch.object(Path, "home", return_value=root))
        self.enterContext(patch.object(gate.signal, "signal"))
        self.enterContext(patch.object(gate, "STOP", Event()))
        self.enterContext(patch.object(gate, "host_check", return_value="mini"))
        self.enterContext(patch.object(gate, "run", side_effect=self.probe))
        self.enterContext(patch.object(gate, "disk_writes", return_value={"1": 42}))
        self.enterContext(patch.object(gate, "docker_ready"))
        self.enterContext(patch.object(gate, "no_project"))
        self.enterContext(patch.object(gate, "pins", return_value={"cognee": "pinned"}))
        self.enterContext(patch.object(gate, "image_sizes", return_value={"cognee": 1024}))
        self.enterContext(patch.object(gate, "model_cache", return_value=1024))
        self.enterContext(patch.object(gate, "work", return_value={}))

    def probe(self, _args, label):
        if label == "checkout status":
            return ""
        if label == "Checkout SHA":
            return "sha"
        if label == "S-1/S-2 runner process check":
            return "Runner.Worker\n" * next(self.worker_counts)
        key = label.removeprefix("S-9 sample ")
        if key == "host_ps":
            return SAMPLE_OUTPUTS[key] + "1024 2.00 /runner/Runner.Worker\n" * next(self.worker_counts)
        return SAMPLE_OUTPUTS[key]

    def cli(self, *args):
        with (patch.object(sys, "argv", ["gate0", "--run", str(self.directory), "--host", "mini", *args]),
              contextlib.redirect_stdout(io.StringIO()) as stdout):
            gate.main()
        return stdout.getvalue()

    def test_default_requires_two_workers(self):
        self.worker_counts = repeat(2)
        self.assertEqual(self.cli("preflight", "a"), "READY phase a\n")
        self.worker_counts = iter([0])
        with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as error:
            self.cli("phase", "a")
        self.assertEqual(error.exception.code, 1)
        self.assertIn("Baseline requires two ordinary CI workers throughout; observed 0", stderr.getvalue())
        self.assertEqual(gate.load(self.directory / "a.json")["baseline_workers"], 2)
        gate.runner_rule(2, "a", initial=False)
        with self.assertRaisesRegex(gate.Blocked, "observed 1"):
            gate.runner_rule(1, "a", initial=False)

    def test_zero_workers_measured_and_reported(self):
        self.worker_counts = repeat(0)
        self.assertEqual(self.cli(*self.options, "phase", "a"), "MEASURED phase a\n")
        evidence = gate.load(self.directory / "a.json")
        self.assertEqual(evidence["baseline_workers"], 0)
        self.assertEqual(evidence["owner_decision_ref"], self.reference)
        self.assertEqual(evidence["metrics"]["peak_runner_workers"], 0)
        report = self.cli("report")
        self.assertIn("Owner-decided deviation. Decision reference: " + self.reference, report)
        self.assertIn(f"**{BASELINE_NOTE}**", report)

    def test_zero_workers_blocks_when_a_worker_appears(self):
        # Initial worker probe, preflight sample, first observation, next observation.
        self.worker_counts = iter([0, 0, 0, 1])
        with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as error:
            self.cli(*self.options, "phase", "a")
        self.assertEqual(error.exception.code, 1)
        self.assertIn("Baseline requires 0 ordinary CI workers throughout; observed 1", stderr.getvalue())
        evidence = gate.load(self.directory / "a.json")
        self.assertEqual(evidence["status"], "BLOCKED")
        self.assertEqual(evidence["baseline_workers"], 0)
        self.assertEqual(evidence["owner_decision_ref"], self.reference)
        self.assertIn(BASELINE_NOTE, self.cli("report"))

    def test_report_shows_early_block_without_run_metadata(self):
        reason = "Use a clean checkout at the reviewed SHA"
        with (patch.object(gate, "run", return_value=" M tracked-file\n"),
              contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as error):
            self.cli(*self.options, "phase", "a")
        self.assertEqual(error.exception.code, 1)
        self.assertIn(reason, stderr.getvalue())
        self.assertFalse((self.directory / "run.json").exists())

        report = self.cli("report")
        self.assertIn("Run metadata unavailable", report)
        self.assertIn("| a | BLOCKED |", report)
        self.assertIn(f"Phase a BLOCKED — {reason}", report)
        self.assertIn("Phase a baseline worker requirement: 0.", report)
        self.assertIn("Decision reference: " + self.reference, report)
        self.assertIn(f"**{BASELINE_NOTE}**", report)
        self.assertIn("Evidence complete: no", report)

    def test_one_worker_is_rejected_before_host_check(self):
        self.worker_counts = repeat(1)
        options = ["--baseline-workers", "1", *self.options[2:]]
        for command in ("phase", "preflight"):
            with self.subTest(command=command):
                with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as error:
                    self.cli(*options, command, "a")
                self.assertEqual(error.exception.code, 2)
                self.assertIn("invalid choice", stderr.getvalue())
        gate.host_check.assert_not_called()

    def test_zero_worker_preflight_and_initial_mismatch(self):
        self.worker_counts = repeat(0)
        self.assertEqual(self.cli(*self.options, "preflight", "a"), "READY phase a\n")
        self.worker_counts = repeat(1)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            self.cli(*self.options, "phase", "a")
        self.assertEqual(error.exception.code, 1)
        report = self.cli("report")
        self.assertIn("Phase a BLOCKED", report)
        self.assertIn(BASELINE_NOTE, report)

    def test_registered_decision_is_recorded_with_its_digests(self):
        self.worker_counts = repeat(0)
        self.assertEqual(self.cli(*self.options, "phase", "a"), "MEASURED phase a\n")
        decision = gate.load(self.directory / "a.json")["owner_decision"]
        registry = json.loads(gate.DECISIONS.read_text(encoding="utf-8"))["decisions"][0]
        self.assertEqual(decision["id"], "BLK-G0-A")
        self.assertEqual(decision["record_sha256"], hashlib.sha256(registry["record"].encode("utf-8")).hexdigest())
        self.assertEqual(decision["registry_sha256"], hashlib.sha256(gate.DECISIONS.read_bytes()).hexdigest())

    def test_unregistered_or_caller_supplied_owner_reference_is_rejected_before_host_check(self):
        self.worker_counts = repeat(0)
        cases = [
            ("free text", ["--owner-decision-ref", "Refs #9 (test decision)"]),
            ("unknown decision", ["--owner-decision-ref", "decisions-log 2026-11-21 BLK-G0-Z"]),
            ("wrong date", ["--owner-decision-ref", "decisions-log 2026-11-20 BLK-G0-A"]),
            ("other source", ["--owner-decision-ref", "report 2026-11-21 BLK-G0-A"]),
            ("self-made record file", ["--owner-decision-ref", self.reference, "--owner-decision-file", "decision.md"]),
        ]
        for name, options in cases:
            with self.subTest(case=name), contextlib.redirect_stderr(io.StringIO()) as stderr, \
                    self.assertRaises(SystemExit) as error:
                self.cli("--baseline-workers", "0", *options, "phase", "a")
            self.assertEqual(error.exception.code, 2, stderr.getvalue())
        gate.host_check.assert_not_called()
        self.assertFalse((self.directory / "a.json").exists())

    def test_registry_entry_must_be_owner_signed_intact_and_scoped(self):
        entry = json.loads(gate.DECISIONS.read_text(encoding="utf-8"))["decisions"][0]
        tampered = [
            ("other signer", {**entry, "signer": "Opus"}),
            ("edited record", {**entry, "record": entry["record"] + " (edited)"}),
            ("record of another decision", {**entry, "record": "2026-11-21 BLK-G0-B", "record_sha256":
                                           hashlib.sha256(b"2026-11-21 BLK-G0-B").hexdigest()}),
            ("phase b", {**entry, "authorizes": {**entry["authorizes"], "phase": "b"}}),
            ("two workers", {**entry, "authorizes": {**entry["authorizes"], "baseline_workers": 2}}),
            ("duplicate", None),
        ]
        for name, changed in tampered:
            with self.subTest(case=name):
                registry = self.directory.parent / f"registry-{len(name)}.json"
                registry.write_text(json.dumps({"version": 1, "decisions": [entry, entry] if changed is None else [changed]}))
                with self.assertRaises(ValueError):
                    gate.owner_decision(self.reference, registry)
        self.assertEqual(gate.owner_decision(self.reference)["id"], "BLK-G0-A")

    def test_invalid_baseline_options_fail_before_host_check(self):
        for args in (("--baseline-workers", "3", "phase", "a"),
                     ("--baseline-workers", "0", "phase", "a"),
                     (*self.options, "phase", "b")):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                self.cli(*args)
            self.assertEqual(error.exception.code, 2)
        gate.host_check.assert_not_called()


class OwnershipTest(unittest.TestCase):
    def test_cleanup_uses_inspected_labels_and_preserves_foreign_resources(self):
        owned = {
            "container": CONTAINER_ID, "network": "c" * 64,
            "volume": gate.resource_name("data", RUN_ID),
        }
        foreign_volume = gate.resource_name("pgdata", RUN_ID)
        resources = {
            "container": [owned["container"], "d" * 64],
            "network": [owned["network"], "e" * 64],
            "volume": [owned["volume"], foreign_volume, gate.MODEL_VOLUME],
        }
        removed = []
        listed = set()

        def probe(args, _label, **_options):
            self.assertEqual(args[:3], gate.DOCKER)
            kind, action, *rest = args[3:]
            if kind == "ps" or action == "ls":
                kind = "container" if kind == "ps" else kind
                self.assertIn(f"label={gate.PROJECT_LABEL}={gate.PROJECT}", rest)
                self.assertIn(f"label={gate.RUN_LABEL}={RUN_ID}", rest)
                if kind not in listed:
                    listed.add(kind)
                    return "\n".join(resources[kind])
                # Foreign resources observed in the first snapshot no longer match.
                return "\n".join(r for r in resources[kind] if r in (owned[kind], gate.MODEL_VOLUME))
            resource = rest[-1]
            self.assertNotEqual(resource, gate.MODEL_VOLUME)
            if action == "inspect":
                return json.dumps({
                    gate.PROJECT_LABEL: gate.PROJECT,
                    gate.RUN_LABEL: RUN_ID if resource == owned[kind] else "legacy-or-other-run",
                })
            self.assertEqual(action, "rm")
            resources[kind].remove(resource)
            removed.append((kind, resource))
            return ""

        with patch.object(gate, "docker_ready"), patch.object(gate, "run", side_effect=probe):
            gate.cleanup(RUN_ID)
            gate.cleanup(RUN_ID)
        self.assertEqual(removed, list(owned.items()))

    def test_disappearing_client_and_persistent_failure_do_not_interrupt_cleanup(self):
        for stage in ("inspect", "rm"):
            for disappears in (True, False):
                with self.subTest(stage=stage, disappears=disappears):
                    resources = {"container": [CONTAINER_ID, "c" * 64], "network": ["d" * 64],
                                 "volume": [gate.resource_name("data", RUN_ID)]}
                    queries = []

                    def inventory(kind, run_id):
                        self.assertEqual(run_id, RUN_ID)
                        queries.append(kind)
                        return resources[kind].copy()

                    def probe(args, _label, **_options):
                        kind, action = args[3:5]
                        resource = args[-1]
                        if resource == CONTAINER_ID and action == stage:
                            if disappears:
                                resources[kind].remove(resource)
                            raise gate.Blocked("command failed")
                        if action == "inspect":
                            return json.dumps({gate.PROJECT_LABEL: gate.PROJECT, gate.RUN_LABEL: RUN_ID})
                        self.assertEqual(action, "rm")
                        resources[kind].remove(resource)
                        return ""

                    with (patch.object(gate, "docker_ready"), patch.object(gate, "run", side_effect=probe),
                          patch.object(gate, "project_resources", side_effect=inventory)):
                        if disappears:
                            gate.cleanup(RUN_ID)
                        else:
                            with self.assertRaisesRegex(gate.Blocked, "container remaining: " + CONTAINER_ID):
                                gate.cleanup(RUN_ID)
                    self.assertEqual(queries, ["container", "network", "volume"] * 2)
                    self.assertEqual(resources, {"container": [] if disappears else [CONTAINER_ID],
                                                 "network": [], "volume": []})

    def test_failed_final_query_is_reported_and_other_kinds_are_verified(self):
        with (patch.object(gate, "docker_ready"),
              patch.object(gate, "project_resources", side_effect=[
                  [], [], [], gate.Blocked("query failed"), [], ["unexpected-labelled-volume"],
              ]), self.assertRaisesRegex(gate.Blocked, "container inventory unavailable.*unexpected-labelled-volume")):
            gate.cleanup(RUN_ID)

    def test_compose_overlay_labels_all_created_resources(self):
        images = {name: "fixture-image" for name in ("postgres", "temporal", "temporal-schema")}
        for extra in (None, gate.phase_e_config(images)):
            compose = json.loads(gate.compose_config(RUN_ID, extra))
            for kind in ("services", "networks", "volumes"):
                for resource in compose[kind].values():
                    self.assertEqual(resource["labels"], {gate.RUN_LABEL: RUN_ID})
            self.assertNotIn("models", compose["volumes"])
        self.assertEqual(compose["services"]["postgres"]["volumes"], ["pgdata:/var/lib/postgresql/data"])

    def test_phase_b_pins_a_fresh_auth_secret_only_in_the_compose_environment(self):
        calls = []

        def probe(args, label, **kwargs):
            calls.append((args, label, kwargs))
            return ""

        secrets_seen = []
        for _ in range(2):
            calls.clear()
            gate.STOP.clear()
            with patch.object(gate, "run", side_effect=probe), patch.object(gate, "client"), \
                    patch.object(gate.STOP, "wait"), TemporaryDirectory() as directory:
                gate.work("b", Path(directory), {"node": "local-image"}, RUN_ID, Event())
            up = [call for call in calls if "up" in call[0]]
            self.assertEqual(len(up), 1)
            secret = up[0][2]["env"]["BRAIN_JWT_SECRET"]
            self.assertRegex(secret, r"^[a-f0-9]{64}$")
            secrets_seen.append(secret)
            for args, label, kwargs in calls:
                # Never in argv, labels or stdin; only the cold-start Compose process gets it.
                self.assertNotIn(secret, " ".join(args) + label + repr(kwargs.get("data")))
                if call_env := kwargs.get("env"):
                    self.assertIs(call_env, up[0][2]["env"])
            check = [call for call in calls if "exec" in call[0]]
            self.assertEqual(len(check), 1)
            self.assertEqual(check[0][0][-1], 'test -n "$FASTAPI_USERS_JWT_SECRET"')
            self.assertNotIn("env", check[0][2])
        self.assertNotEqual(*secrets_seen)
        compose = gate.HERE.joinpath("compose.yml").read_text()
        self.assertRegex(compose, r"(?m)^      FASTAPI_USERS_JWT_SECRET: \$\{BRAIN_JWT_SECRET:-\}$")
        self.assertRegex(compose, r"(?m)^    mem_limit: 6g$")
        self.assertRegex(compose, r"(?m)^    memswap_limit: 6g$")
        self.assertIn(("CPU / RAM / disk", "Cognee ≤ 2 CPU / 6 GiB / 10 GiB"), gate.THRESHOLDS)

    def test_client_passes_principal_via_stdin_and_uses_owned_network(self):
        principal = b'{"token":"test-principal"}'
        with patch.object(gate, "run") as command:
            gate.client({"node": "local-image"}, RUN_ID, "ingest", config=principal)
        args, _label = command.call_args.args
        self.assertIn(f"{gate.RUN_LABEL}={RUN_ID}", args)
        self.assertIn(gate.resource_name("net", RUN_ID), args)
        self.assertNotIn(principal.decode(), " ".join(args))
        self.assertEqual(command.call_args.kwargs["data"], principal)


class TeardownTest(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(Path, "home", return_value=base))
        self.directory = base / "gate0-evidence" / "run"
        self.directory.mkdir(parents=True)
        self.private = gate.private_path(self.directory, RUN_ID)
        self.private.mkdir(mode=0o700, parents=True)
        (self.private / "principal.json").touch(mode=0o600)
        self.events = []
        self.pins = {"cognee": "pinned"}
        gate.save(self.directory / "owns-project", {"id": RUN_ID})
        gate.save(self.directory / "run.json", {"id": RUN_ID, "host": "mini", "pins": self.pins, "sha": "sha"})
        for phase in "ab":
            gate.save(self.directory / f"{phase}.json", {"status": "MEASURED"})
        self.enterContext(patch.object(gate, "STOP", Event()))
        self.enterContext(patch.object(gate, "run", side_effect=lambda _args, label: "sha" if label == "Checkout SHA" else ""))
        self.enterContext(patch.object(gate, "pins", return_value=self.pins))
        self.enterContext(patch.object(gate, "image_sizes", return_value={"cognee": 1024}))
        self.enterContext(patch.object(gate, "model_cache", return_value=1024))
        self.preflight = self.enterContext(patch.object(gate, "preflight"))
        self.cleanup = self.enterContext(patch.object(
            gate, "cleanup", side_effect=lambda run_id: self.events.append(("cleanup", run_id))))

    def test_principal_is_outside_evidence_parent_and_removed_at_teardown(self):
        self.assertFalse(self.private.is_relative_to(self.directory.parent.resolve()))
        self.assertEqual(list(self.directory.parent.rglob("principal.json")), [])
        with self.assertRaisesRegex(gate.Blocked, "outside the evidence tree"):
            gate.private_path(self.private.parent / "run", RUN_ID)
        gate.teardown(self.directory)
        self.assert_cleaned()

    def assert_cleaned(self):
        self.cleanup.assert_called_once_with(RUN_ID)
        self.assertFalse(self.private.exists())
        self.assertFalse((self.directory / "owns-project").exists())

    def test_stop_iteration_still_tears_down_before_recording_blocked(self):
        save = gate.save
        def log_save(path, value):
            if path.name == "c.json":
                self.events.append(("blocked", value["status"]))
            save(path, value)
        with (patch.object(gate, "snapshot", side_effect=StopIteration),
              patch.object(gate, "save", side_effect=log_save),
              self.assertRaises(gate.Blocked)):
            gate.measure(self.directory, "mini", "phase", "c")
        self.assert_cleaned()
        self.assertEqual(self.events, [("cleanup", RUN_ID), ("blocked", "BLOCKED")])

    def test_full_disk_during_sampling_and_blocked_evidence_still_tears_down(self):
        def sample(_pool, values, *_args, **_options):
            values["swap_bytes"] = 0

        open_file = Path.open
        def full_disk(path, mode="r", *args, **options):
            if path.name in {"c.jsonl", "cleanup.tmp", "c.tmp"}:
                self.events.append(("write", path.name))
                raise OSError(errno.ENOSPC, "disk full")
            return open_file(path, mode, *args, **options)

        with (patch.object(gate, "snapshot", side_effect=sample),
              patch.object(Path, "open", full_disk),
              contextlib.redirect_stderr(io.StringIO()) as stderr,
              self.assertRaises(gate.Blocked)):
            gate.measure(self.directory, "mini", "phase", "c")
        self.assert_cleaned()
        self.assertEqual(self.events, [
            ("write", "c.jsonl"), ("cleanup", RUN_ID), ("write", "cleanup.tmp"), ("write", "c.tmp"),
        ])
        self.assertIn("Could not persist BLOCKED evidence", stderr.getvalue())

    def test_preflight_breach_uses_the_same_teardown(self):
        self.preflight.side_effect = gate.Blocked("S-1 CI has priority")
        with self.assertRaisesRegex(gate.Blocked, "S-1 CI has priority"):
            gate.measure(self.directory, "mini", "preflight", "d")
        self.assert_cleaned()
        self.assertEqual(gate.load(self.directory / "preflight-d.json")["status"], "BLOCKED")

    def test_corrupt_phase_metadata_still_tears_down(self):
        (self.directory / "b.json").write_text("{")
        with self.assertRaises(gate.Blocked):
            gate.measure(self.directory, "mini", "phase", "c")
        self.assert_cleaned()

    def test_cleanup_failure_still_removes_token_and_keeps_retry_marker(self):
        self.cleanup.side_effect = gate.Blocked("Docker unavailable")
        with self.assertRaisesRegex(gate.Blocked, "Docker unavailable"):
            gate.teardown(self.directory)
        self.assertFalse(self.private.exists())
        self.assertEqual(gate.ownership_id(self.directory), RUN_ID)


if __name__ == "__main__":
    unittest.main()
