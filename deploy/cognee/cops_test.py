"""Offline tests for C-OPS, the read-only sampler and the dormant A3 revision 2 contract."""

import hashlib
import json
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

here = Path(__file__).resolve().parent
contract = runpy.run_path(str(here / "contract_v2.py"))
cops, sampler = contract["cops"], contract["sampler"]
Refused = cops.Refused
RUN, SHA = "brain-real-123-1", "a" * 40
OTHER = "brain-real-999-1"


def request(seq, row, op, **extra):
    return json.dumps({"v": 1, "seq": seq, "row": row, "op": op, **extra}).encode()


def rechain(lines, run=RUN, sha=SHA):
    """Recompute the hash chain after editing records, so only the plan check can catch the edit."""
    previous = cops.digest({"runId": run, "candidateSha": sha, "protocol": cops.PROTOCOL_VERSION})
    out = []
    for record in lines:
        record = {k: v for k, v in record.items() if k != "digest"}
        record["prev"] = previous
        previous = cops.digest(record)
        out.append(json.dumps({**record, "digest": previous}))
    return "\n".join(out)


class Channel(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.journal, self.acks = root / "control-ops.jsonl", root / "acks"
        self.acks.mkdir()
        self.calls = []
        ticks = iter(range(1000, 10**9, 7))
        self.channel = cops.Channel(RUN, SHA, {op: (lambda op=op: self.calls.append(op)) for op in cops.ENABLED},
                                    self.journal, self.acks, clock=lambda: next(ticks), wall=lambda: 1_795_000_000.0)

    def refused(self, raw, code):
        with self.assertRaises(Refused) as caught:
            self.channel.handle(raw)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(self.calls, [], "a refused request must not reach an executor")

    def full_run(self):
        self.channel.open_row("BR-09")
        self.channel.handle(request(1, "BR-09", "pause"))
        self.channel.handle(request(2, "BR-09", "unpause"))
        self.channel.close_row("BR-09")
        self.channel.open_row("BR-24")
        self.channel.handle(request(3, "BR-24", "resource-mark"))
        self.channel.close_row("BR-24")
        return self.channel.seal()

    def test_enabled_sequence_runs_journals_and_acks(self):
        terminal = self.full_run()
        self.assertEqual(self.calls, ["pause", "unpause", "resource-mark"])
        self.assertEqual(json.loads((self.acks / "2.json").read_text()), {"seq": 2, "status": "done"})
        result = cops.verify_journal(self.journal.read_text(), RUN, SHA, {"BR-09", "BR-24"})
        self.assertEqual(result, {"valid": True, "problems": [], "ops": 3, "lastSeq": 3, "terminalDigest": terminal,
                                  "evidence": []})

    def test_a3s1_f03_a_correct_label_at_the_wrong_time_never_reaches_the_executor(self):
        self.refused(request(1, "BR-09", "pause"), "row_not_active")
        self.setUp()
        self.channel.open_row("BR-24")
        self.refused(request(1, "BR-09", "pause"), "row_not_active")
        self.setUp()
        self.channel.open_row("BR-09")
        self.channel.close_row("BR-09")
        self.refused(request(1, "BR-09", "pause"), "row_not_active")

    def test_row_windows_are_control_only_and_one_at_a_time(self):
        self.channel.open_row("BR-09")
        for call in (lambda: self.channel.open_row("BR-24"), lambda: self.channel.close_row("BR-24")):
            with self.assertRaises(Refused):
                call()

    def test_sequence_gap_and_replay_are_refused(self):
        self.channel.open_row("BR-09")
        self.refused(request(2, "BR-09", "pause"), "sequence_gap_or_replay")
        self.setUp()
        self.channel.open_row("BR-09")
        self.channel.handle(request(1, "BR-09", "pause"))
        self.calls.clear()
        self.refused(request(1, "BR-09", "pause"), "sequence_gap_or_replay")

    def test_row_schedule_quota_and_order(self):
        self.channel.open_row("BR-01")
        self.refused(request(1, "BR-01", "pause"), "row_has_no_operations")
        self.setUp()
        self.channel.open_row("BR-09")
        self.refused(request(1, "BR-09", "stop"), "operation_not_in_row_schedule")
        self.setUp()
        self.channel.open_row("BR-09")
        self.refused(request(1, "BR-09", "unpause"), "operation_out_of_order")
        self.setUp()
        self.channel.open_row("BR-24")
        self.channel.handle(request(1, "BR-24", "resource-mark"))
        self.calls.clear()
        self.refused(request(2, "BR-24", "resource-mark"), "operation_quota_exceeded")

    def test_operations_of_later_steps_are_dormant(self):
        self.channel.open_row("BR-02")
        self.refused(request(1, "BR-02", "stop"), "operation_dormant")

    def test_requests_carry_no_arguments_and_close_the_channel_when_malformed(self):
        self.channel.open_row("BR-09")
        self.refused(request(1, "BR-09", "pause", target="cognee"), "invalid_request")
        self.refused(request(2, "BR-09", "pause"), "channel_closed")
        self.setUp()
        self.refused(b"x" * 300, "invalid_request")

    def test_an_executor_failure_is_recorded_without_its_message(self):
        def boom():
            raise RuntimeError("secret detail")
        self.channel.execute["pause"] = boom
        self.channel.open_row("BR-09")
        with self.assertRaises(Refused) as caught:
            self.channel.handle(request(1, "BR-09", "pause"))
        self.assertEqual(caught.exception.code, "executor_failed")
        self.assertNotIn("secret detail", self.journal.read_text())
        self.assertEqual(json.loads((self.acks / "1.json").read_text())["status"], "failed")

    def test_a3s1_f04_a_sealed_valid_chain_missing_a_mandatory_operation_fails_the_plan(self):
        self.channel.open_row("BR-09")
        self.channel.handle(request(1, "BR-09", "pause"))
        self.channel.close_row("BR-09")
        self.channel.seal()
        result = cops.verify_journal(self.journal.read_text(), RUN, SHA, {"BR-09"})
        self.assertFalse(result["valid"])
        self.assertIn("row_operations_mismatch:BR-09", result["problems"])
        # An expected row that never ran is a plan failure too.
        self.assertIn("row_window_count:BR-24:0", cops.verify_journal(self.journal.read_text(), RUN, SHA,
                                                                      {"BR-09", "BR-24"})["problems"])

    def test_a3s1_f04_failed_ops_and_wrong_request_digests_are_problems_not_counted_ops(self):
        def boom():
            raise RuntimeError("x")
        self.channel.execute["unpause"] = boom
        self.channel.open_row("BR-09")
        self.channel.handle(request(1, "BR-09", "pause"))
        with self.assertRaises(Refused):
            self.channel.handle(request(2, "BR-09", "unpause"))
        self.channel.close_row("BR-09")
        self.channel.seal()
        result = cops.verify_journal(self.journal.read_text(), RUN, SHA, {"BR-09"})
        self.assertEqual(result["ops"], 1)
        self.assertIn("op_failed:BR-09:unpause:executor_failed", result["problems"])
        # The failed journal stays readable for diagnostics: no exception, the problems are listed.
        self.setUp()
        self.full_run()
        records = [json.loads(line) for line in self.journal.read_text().splitlines()]
        records[1]["requestDigest"] = "f" * 64
        self.assertIn("request_digest_mismatch:1", cops.verify_journal(rechain(records), RUN, SHA, {"BR-09", "BR-24"})["problems"])
        # An op moved before its row window opened, with a valid chain, is caught.
        records[1]["requestDigest"] = cops.digest({"v": 1, "seq": 1, "row": "BR-09", "op": "pause"})
        moved = [records[1], records[0], *records[2:]]
        problems = cops.verify_journal(rechain(moved), RUN, SHA, {"BR-09", "BR-24"})["problems"]
        self.assertIn("op_outside_row_window:1", problems)

    def test_journal_tamper_truncation_and_other_run_are_rejected(self):
        self.full_run()
        lines = self.journal.read_text().splitlines()
        tampered = json.loads(lines[1])
        tampered["status"] = "refused"
        cases = {
            "journal_chain_broken": "\n".join([lines[0], json.dumps(tampered), *lines[2:]]),
            "journal_not_sealed": "\n".join(lines[:-1]),
            "journal_record_shape": "\n".join([lines[0], json.dumps({"type": "op"}), *lines[2:]]),
        }
        for code, text in cases.items():
            with self.subTest(code), self.assertRaises(Refused) as caught:
                cops.verify_journal(text, RUN, SHA, {"BR-09", "BR-24"})
            self.assertEqual(caught.exception.code, code)
        with self.assertRaises(Refused) as caught:
            cops.verify_journal("\n".join(lines), OTHER, SHA, {"BR-09", "BR-24"})
        self.assertEqual(caught.exception.code, "journal_chain_broken")

    def test_confirmation_f04_operation_timestamps_must_fit_the_row_window(self):
        self.full_run()
        records = [json.loads(line) for line in self.journal.read_text().splitlines()]
        for field, boundary, offset in (("startNs", records[0]["atNs"], -1), ("endNs", records[3]["atNs"], 1)):
            for delta in (offset, 0):
                with self.subTest(field=field, delta=delta):
                    edited = [dict(record) for record in records]
                    edited[1][field] = boundary + delta
                    result = cops.verify_journal(rechain(edited), RUN, SHA, {"BR-09", "BR-24"})
                    self.assertEqual(result["valid"], delta == 0)
                    if delta:
                        self.assertIn("op_outside_row_window:1", result["problems"])


class Selection(unittest.TestCase):
    def policy(self, **value):
        path = Path(tempfile.mkdtemp()) / "contract-policy.json"
        path.write_text(json.dumps({"version": 1, "contractVersion": "legacy", "v2Admission": "closed", **value}))
        return path

    def test_shipped_policy_selects_legacy_and_keeps_v2_dormant(self):
        self.assertEqual(json.loads((here / "contract-policy.json").read_text()),
                         {"version": 1, "contractVersion": "legacy", "v2Admission": "closed"})
        self.assertEqual(cops.select_contract(here / "contract-policy.json"), "legacy")

    def test_v2_needs_open_admission_and_unknown_versions_are_refused(self):
        with self.assertRaises(Refused) as caught:
            cops.select_contract(self.policy(contractVersion="a3-rev2"))
        self.assertEqual(caught.exception.code, "contract_v2_dormant")
        self.assertEqual(cops.select_contract(self.policy(contractVersion="a3-rev2", v2Admission="open")), "a3-rev2")
        for bad in ({"contractVersion": "v1"}, {"v2Admission": "maybe"}, {"extra": True}):
            with self.subTest(bad), self.assertRaises(Refused):
                cops.select_contract(self.policy(**bad))

    def test_v2_validator_is_dormant_even_when_selected(self):
        with self.assertRaises(Refused) as caught:
            contract["validate_v2"](here / "contract-policy.json")
        self.assertEqual(caught.exception.code, "contract_v2_not_selected")
        with self.assertRaises(Refused) as caught:
            contract["validate_v2"](self.policy(contractVersion="a3-rev2", v2Admission="open"))
        self.assertEqual(caught.exception.code, "contract_v2_validator_not_merged")

    def test_legacy_validator_refuses_unless_legacy_is_selected(self):
        validator = runpy.run_path(str(here / "validate-real-evidence.py"))
        self.assertTrue(validator["legacy_selected"](here / "contract-policy.json"))
        self.assertFalse(validator["legacy_selected"](self.policy(contractVersion="a3-rev2", v2Admission="open")))
        self.assertFalse(validator["legacy_selected"](self.policy(contractVersion="a3-rev2")))


PROBE = {"version": 1, "runId": RUN, "candidateSha": SHA, "fixtures": [1, 2], "eventId": "probe-1", "probeInterval": [1.0, 2.0],
         "detectors": {"E1": {"verdict": "pass", "code": None}, "E2": {"verdict": "pass", "code": None},
                       "E3": {"verdict": "fail", "code": "foreign_candidate"}, "E4": {"verdict": "blocked", "code": "detector_dead"}},
         "e5Ref": "b" * 64,
         "br18": {"probes": [], "delete": {}, "facts": {}, "entityFate": {}, "verdict": {}}}
ROW = {"verdict": "pass", "code": None, "activityIds": ["5"], "participants": ["builder:investigator"],
       "auditDigest": "c" * 64, "readbackDigest": "d" * 64}
SCAN = {"workflows": 5, "histories": 5, "events": 30, "pages": 10, "payloads": 30, "findings": 0, "artifactsScanned": 10,
        "artifactFindings": 0}
TEMPORAL_ROWS = ("BR-02", "BR-07", "BR-10", "BR-20", "BR-27", "BR-28")
WORKFLOW_ROWS = contract["temporal"].WORKFLOW_ROWS
WORKFLOWS = {row: {"workflows": [{"subcase": "main", "workflowId": row, "taskQueue": "q",
                                   "activities": [{"type": "reason", "participant": "builder", "attempt": 1}]}]}
             for row in WORKFLOW_ROWS}
LOCK = {"version": 1, "runId": RUN, "candidateSha": SHA, "namespace": RUN, "lockedAtNs": 1,
        "rows": {**WORKFLOWS, "BR-10": {**WORKFLOWS["BR-10"], "expectedDigest": "b" * 64},
                 "BR-02": {**WORKFLOWS["BR-02"], "deadlineNs": 200},
                 "BR-20": {"scanOnly": True, "scans": list(WORKFLOW_ROWS)}}}
STARTS = [{"workflowId": row, "runId": "run-" + row, "taskQueue": "q", "sentAtNs": 10, "ackAtNs": 20,
           "source": "server-start-ack"} for row in WORKFLOW_ROWS]
DIGESTS = [{"row": row, "workflowId": row, "runId": "run-" + row, "historyDigest": contract["temporal"]._digest([row])}
           for row in WORKFLOW_ROWS]
CONTROL_SCAN = {**SCAN, "manifestDigest": contract["temporal"]._digest(LOCK), "historyDigests": DIGESTS}
TEMPORAL = {"version": 1, "runId": RUN, "candidateSha": SHA, "namespace": RUN, "manifestDigest": CONTROL_SCAN["manifestDigest"],
            "rows": {**dict.fromkeys(TEMPORAL_ROWS, ROW),
                     "BR-20": {**ROW, "verdict": "blocked", "code": "br20_temporal_api_limits_unproven"}},
            "historyDigests": DIGESTS, "scan": SCAN, "scanCoverage": "all-ten-files", "verdict": "blocked"}


def validate_receipt(value):
    contract["validate_temporal"](value, RUN, SHA, LOCK, STARTS, CONTROL_SCAN)


def with_row(row, **change):
    return {**TEMPORAL["rows"], row: {**ROW, **change}}


class Manifest(unittest.TestCase):
    def test_confirmation_f06_probe_requires_a_recorder_event_id(self):
        missing = {key: value for key, value in PROBE.items() if key != "eventId"}
        with self.assertRaises(Refused):
            contract["validate_partition_probe"](missing, RUN, SHA)
        for invalid in (None, True, 1, "", " "):
            with self.subTest(invalid=invalid), self.assertRaises(Refused):
                contract["validate_partition_probe"]({**PROBE, "eventId": invalid}, RUN, SHA)
        contract["validate_partition_probe"](PROBE, RUN, SHA)

    def test_confirmation_f06_control_file_version_is_an_integer(self):
        for version in (True, 1.0):
            with self.subTest(version=version), self.assertRaises(Refused):
                validate_receipt({**TEMPORAL, "version": version})

    def test_f10_receipt_matches_control_scan_and_every_locked_row_workflow_and_ack(self):
        with self.assertRaises(Refused) as caught:
            contract["validate_temporal"](TEMPORAL, RUN, SHA)
        self.assertEqual(caught.exception.code, "temporal_control_evidence_missing")
        for change in ({"row": "BR-10"}, {"workflowId": "BR-10"}, {"runId": "run-other"},
                       {"historyDigest": DIGESTS[1]["historyDigest"]}, {"historyDigest": "a" * 64}):
            with self.subTest(change), self.assertRaises(Refused) as caught:
                validate_receipt({**TEMPORAL, "historyDigests": [{**DIGESTS[0], **change}, *DIGESTS[1:]]})
            self.assertEqual(caught.exception.code, "temporal_history")
        extra = {**WORKFLOWS["BR-07"]["workflows"][0], "workflowId": "aux"}
        lock = {**LOCK, "rows": {**LOCK["rows"], "BR-07": {"workflows": [*WORKFLOWS["BR-07"]["workflows"], extra]}}}
        starts = [*STARTS, {**STARTS[0], "workflowId": "aux", "runId": "run-aux"}]
        digest = contract["temporal"]._digest(lock)
        with self.assertRaises(Refused) as caught:
            contract["validate_temporal"]({**TEMPORAL, "manifestDigest": digest}, RUN, SHA, lock, starts,
                                          {**CONTROL_SCAN, "manifestDigest": digest})
        self.assertEqual(caught.exception.code, "temporal_scan")
        with self.assertRaises(Refused) as caught:
            validate_receipt({**TEMPORAL, "rows": dict.fromkeys(TEMPORAL_ROWS, ROW), "verdict": "pass"})
        self.assertEqual(caught.exception.code, "br20_temporal_api_limits_unproven")

    def test_exactly_ten_names(self):
        names = list(contract["TEN_FILES"])
        contract["validate_manifest"](names)
        for bad, code in ((names[:-1], "manifest_missing_or_extra"), (names + ["extra.json"], "manifest_missing_or_extra"),
                          (names + [names[0]], "manifest_duplicate"), (list(contract["LEGACY_FILES"]), "manifest_missing_or_extra")):
            with self.subTest(bad), self.assertRaises(Refused) as caught:
                contract["validate_manifest"](bad)
            self.assertEqual(caught.exception.code, code)

    def test_a3s1_f06_partition_probe_is_closed_field_by_field(self):
        contract["validate_partition_probe"](PROBE, RUN, SHA)
        detectors = PROBE["detectors"]
        for name, value in (
            ("other run", {**PROBE, "runId": OTHER}),
            ("extra key", {**PROBE, "raw": "x"}),
            ("detector missing", {**PROBE, "detectors": {"E1": detectors["E1"]}}),
            ("interval not read before", {**PROBE, "probeInterval": "anything"}),
            ("interval reversed", {**PROBE, "probeInterval": [2.0, 1.0]}),
            ("fixtures empty", {**PROBE, "fixtures": []}),
            ("fixtures duplicate", {**PROBE, "fixtures": [1, 1]}),
            ("pass with a code", {**PROBE, "detectors": {**detectors, "E1": {"verdict": "pass", "code": "x"}}}),
            ("fail without a code", {**PROBE, "detectors": {**detectors, "E3": {"verdict": "fail", "code": None}}}),
            ("detector extra field", {**PROBE, "detectors": {**detectors, "E2": {"verdict": "pass", "code": None, "x": 1}}}),
        ):
            with self.subTest(name), self.assertRaises(Refused):
                contract["validate_partition_probe"](value, RUN, SHA)

    def test_a3s1_f06_temporal_is_closed_field_by_field_and_the_verdict_follows_the_rows(self):
        validate_receipt(TEMPORAL)
        validate_receipt({**TEMPORAL, "rows": with_row("BR-27", verdict="blocked", code="x"), "verdict": "blocked"})
        for name, value in (
            ("pass with no rows", {**TEMPORAL, "rows": {}}),
            ("pass with no history", {**TEMPORAL, "historyDigests": []}),
            ("history not a digest", {**TEMPORAL, "historyDigests": ["nope"]}),
            ("partial coverage", {**TEMPORAL, "scanCoverage": "partial"}),
            ("other sha", {**TEMPORAL, "candidateSha": "b" * 40}),
            ("row extra field", {**TEMPORAL, "rows": with_row("BR-27", raw="x")}),
            ("row without participants", {**TEMPORAL, "rows": with_row("BR-27", participants=[])}),
            ("row digest", {**TEMPORAL, "rows": with_row("BR-27", auditDigest="x")}),
            ("pass over a failed row", {**TEMPORAL, "rows": with_row("BR-27", verdict="fail", code="x")}),
            # A3 S5: namespace, manifest and scan counters are part of the closed record.
            ("other namespace", {**TEMPORAL, "namespace": OTHER}),
            ("manifest missing", {key: value for key, value in TEMPORAL.items() if key != "manifestDigest"}),
            ("manifest not a digest", {**TEMPORAL, "manifestDigest": "x"}),
            ("scan missing", {key: value for key, value in TEMPORAL.items() if key != "scan"}),
            ("scan extra counter", {**TEMPORAL, "scan": {**SCAN, "raw": 1}}),
            ("history count short of the manifest", {**TEMPORAL, "scan": {**SCAN, "workflows": 6}}),
            ("an extra history does not cover a missing row", {**TEMPORAL, "scan": {**SCAN, "workflows": 6, "histories": 6},
                                                               "historyDigests": ["e" * 64] * 5}),
            ("nine artifacts scanned", {**TEMPORAL, "scan": {**SCAN, "artifactsScanned": 9}}),
            ("row outside the temporal rows", {**TEMPORAL, "rows": {**TEMPORAL["rows"], "BR-09": ROW}}),
            ("finding beside a passing run", {**TEMPORAL, "scan": {**SCAN, "findings": 1}}),
            # review-119 F-10: every temporal row is present; the scan covers the five workflow rows.
            ("only BR-27 present", {**TEMPORAL, "rows": {"BR-27": ROW}}),
            ("BR-20 absent", {**TEMPORAL, "rows": {row: ROW for row in TEMPORAL_ROWS if row != "BR-20"}}),
            ("one workflow for five rows", {**TEMPORAL, "scan": {**SCAN, "workflows": 1, "histories": 1},
                                            "historyDigests": ["e" * 64]}),
            ("artifact finding beside a blocked BR-20", {**TEMPORAL, "scan": {**SCAN, "artifactFindings": 1},
                                                         "rows": with_row("BR-20", verdict="blocked", code="x"),
                                                         "verdict": "blocked"}),
        ):
            with self.subTest(name), self.assertRaises(Refused):
                validate_receipt(value)


def container(project, running=True, oom=False, cid="a1" * 32):
    return {"Id": cid, "Name": "/x", "Config": {"Labels": {sampler.PROJECT_LABEL: project, sampler.SERVICE_LABEL: "cognee"}},
            "State": {"Running": running, "OOMKilled": oom}}


class Sampler(unittest.TestCase):
    def reader(self, inspected=None, ps=("a1" * 32,), fail=False, gone=()):
        calls = []

        def read(args):
            calls.append(args)
            if fail:
                raise sampler.SamplerError("sampler_read_failed")
            if args[0] == "ps":
                self.assertIn(f"label={sampler.PROJECT_LABEL}={RUN}", args)
                return "\n".join(ps)
            if args[0] == "stats":
                return "\n".join(json.dumps({"ID": cid[:12], "CPUPerc": "12.5%", "MemUsage": "512MiB / 6GiB"}) for cid in args[5:])
            if args[-1] in gone:
                return sampler.docker_read(args, runner=lambda argv, **_: subprocess.CompletedProcess(
                    argv, 1, stderr=f"Error: No such object: {args[-1]}\n"))
            return json.dumps(inspected or container(RUN))
        read.calls = calls
        return read

    def test_commands_are_read_only(self):
        for args in (["exec", "x", "sh"], ["kill", "x"], ["stats", "x"], ["stop", "x"], ["rm", "x"], []):
            with self.subTest(args), self.assertRaises(sampler.SamplerError):
                sampler.docker_read(args, runner=lambda *a, **k: self.fail("ran a non-read-only command"))

    def test_a3s1_f01_targets_come_from_the_run_and_another_runs_container_is_never_measured(self):
        record = sampler.sample(RUN, SHA, ["cognee"], read=self.reader(), wall=lambda: 100, clock=lambda: 100)
        self.assertEqual(record["containers"]["cognee"]["project"], RUN)
        self.assertEqual(record["containers"]["cognee"]["memBytes"], 512 * 1024 ** 2)
        # Same receipt identity, but the measurement source is another run's container.
        foreign = sampler.sample(RUN, SHA, ["cognee"], read=self.reader(container(OTHER)), wall=lambda: 105, clock=lambda: 105)
        self.assertEqual(foreign["containers"]["cognee"], {"present": False})
        self.assertEqual(foreign["foreign"], ["a1" * 32])
        limits = {"cognee": 6 * 1024 ** 3}
        resources = sampler.build_resources(RUN, SHA, [record, foreign], limits, [], [])
        with self.assertRaises(Refused) as caught:
            contract["validate_resources"](resources, RUN, SHA, (100, 105), {"cognee": [[100, 105]]}, limits, [], [])
        self.assertEqual(caught.exception.code, "resources_foreign_container")

    def test_a3s1_f05_pre_start_teardown_and_read_failures_never_stop_sampling(self):
        # Tick 1 pre-start (nothing exists), tick 2 running, tick 3 removed between ps and inspect,
        # tick 4 the daemon read fails. The loop writes all four samples.
        phases = [self.reader(ps=()), self.reader(), self.reader(gone=("a1" * 32,)), self.reader(fail=True)]
        state = {"tick": 0}

        def sleep(_):
            state["tick"] += 1
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "samples.jsonl"
            sampler.loop(RUN, SHA, ["cognee", "registry"], out, read=lambda args: phases[state["tick"]](args),
                         sleep=sleep, ticks=4)
            records = [json.loads(line) for line in out.read_text().splitlines()]
        self.assertEqual(len(records), 4)
        self.assertEqual(records[0]["containers"], {"cognee": {"present": False}, "registry": {"present": False}})
        self.assertTrue(records[1]["containers"]["cognee"]["running"])
        self.assertEqual(records[1]["containers"]["registry"], {"present": False})
        self.assertEqual(records[2]["containers"]["cognee"], {"present": False})
        self.assertNotIn("error", records[2])
        self.assertEqual(records[3]["error"], "sampler_read_failed")

    def test_confirmation_f05_docker_timeouts_are_recorded_and_the_next_tick_runs(self):
        for command in ("ps", "stats", "inspect"):
            with self.subTest(command=command), tempfile.TemporaryDirectory() as directory:
                healthy = self.reader()
                timed_out = False

                def runner(argv, **options):
                    nonlocal timed_out
                    if argv[1] == command and not timed_out:
                        timed_out = True
                        raise subprocess.TimeoutExpired(argv, options["timeout"])
                    return subprocess.CompletedProcess(argv, 0, stdout=healthy(argv[1:]))

                out = Path(directory) / "samples.jsonl"
                sampler.loop(RUN, SHA, ["cognee"], out, read=lambda args: sampler.docker_read(args, runner),
                             sleep=lambda _: None, ticks=2)
                failed, recovered = [json.loads(line) for line in out.read_text().splitlines()]
                self.assertEqual(failed["error"], "sampler_read_failed")
                self.assertNotIn("error", recovered)
                self.assertGreater(recovered["containers"]["cognee"]["memBytes"], 0)


class Resources(unittest.TestCase):
    LIMITS = {"cognee": 6 * 1024 ** 3}

    @staticmethod
    def item(at, running=True, present=True, components=("cognee",), error=None, metrics=True):
        entry = {"present": present}
        if present:
            entry.update(id="a1" * 32, project=RUN, running=running, oomKilled=False)
            if running and metrics:
                entry.update(cpuPct=12.5, memBytes=512 * 1024 ** 2, memLimit=6 * 1024 ** 3)
        record = {"runId": RUN, "candidateSha": SHA, "at": at, "mono": at, "containers": {name: dict(entry) for name in components}}
        if error:
            record["error"] = error
        return record

    def check(self, samples, window=(100, 120), lifecycle=None, outages=(), marks=(), mutate=None, limits=None):
        limits = self.LIMITS if limits is None else limits
        value = sampler.build_resources(RUN, SHA, samples, limits, list(marks), [list(o) for o in outages])
        if mutate:
            value = json.loads(json.dumps(value))  # edit the receipt independently of control's inputs
            mutate(value)
        contract["validate_resources"](value, RUN, SHA, window, lifecycle or {"cognee": [[100, 120]]},
                                       limits, list(marks), list(outages))

    def refused(self, code, *args, **kwargs):
        with self.assertRaises(Refused) as caught:
            self.check(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_full_coverage_passes(self):
        self.check([self.item(t) for t in (100, 105, 110, 115, 120)])

    def test_peak_memory_over_cap_is_refused(self):
        samples = [self.item(t) for t in (100, 105, 110, 115, 120)]
        samples[2]["containers"]["cognee"]["memBytes"] = self.LIMITS["cognee"] + 1
        self.refused("resources_cap_exceeded", samples)

    def test_confirmation_f02_measured_limits_must_match_control(self):
        samples = [self.item(t) for t in (100, 105, 110, 115, 120)]
        samples[2]["containers"]["cognee"]["memLimit"] = 8 * 1024 ** 3
        self.refused("resources_mem_limit", samples)
        self.refused("resources_mem_limit", samples, limits={})

    def test_confirmation_f02_gap_uses_elapsed_time_between_successful_reads(self):
        samples = [self.item(t) for t in (100, 105, 110, 115, 120)]
        for item, mono in zip(samples, (100, 105, 135, 140, 145)):
            item["mono"] = mono
        self.refused("resources_gap", samples)
        samples[2]["error"] = "sampler_read_failed"
        for item, mono in zip(samples, (100, 105, 110, 116, 121)):
            item["mono"] = mono
        self.refused("resources_gap", samples)
        samples[3]["mono"] = 115
        self.check(samples)

    def test_a3s1_f02_both_window_edges_must_be_covered(self):
        self.refused("resources_window_coverage", [self.item(t) for t in (110, 115, 120)])
        self.refused("resources_window_coverage", [self.item(t) for t in (100, 105, 110)])

    def test_a3s1_f02_a_mid_run_sample_without_components_is_rejected(self):
        samples = [self.item(t) for t in (100, 105, 110, 115, 120)]
        samples[2]["containers"] = {}
        self.refused("resources_inventory", samples)

    def test_a3s1_f02_a_running_component_needs_identity_and_metrics(self):
        samples = [self.item(t) for t in (100, 105, 115, 120)] + [self.item(110, metrics=False)]
        samples.sort(key=lambda item: item["at"])
        self.refused("resources_component_missing", samples)
        samples = [self.item(t) for t in (100, 105, 115, 120)] + [self.item(110, present=False)]
        samples.sort(key=lambda item: item["at"])
        self.refused("resources_component_missing", samples)

    def test_a3s1_f02_host_samples_lost_while_cognee_is_stopped_are_rejected(self):
        lifecycle = {"cognee": [[100, 104], [116, 120]], "registry": [[100, 120]]}
        both = ("cognee", "registry")
        good = [self.item(100, components=both), self.item(105, running=False, components=both),
                self.item(110, running=False, components=both), self.item(115, running=False, components=both),
                self.item(120, components=both)]
        for record in good[1:4]:
            record["containers"]["registry"] = self.item(0)["containers"]["cognee"]
        limits = {**self.LIMITS, "registry": 6 * 1024 ** 3}
        self.check(good, lifecycle=lifecycle, outages=[["cognee", 104, 116]], limits=limits)
        lost = [good[0], good[1], good[4]]  # no host sample between 105 and 120
        self.refused("resources_gap", lost, lifecycle=lifecycle, outages=[["cognee", 104, 116]], limits=limits)
        error = [good[0], good[1], {**good[2], "error": "sampler_read_failed"}, good[3], good[4]]
        self.check(error, lifecycle=lifecycle, outages=[["cognee", 104, 116]], limits=limits)

    def test_a3s1_f02_the_summary_is_recomputed_from_the_samples(self):
        samples = [self.item(t) for t in (100, 105, 110, 115, 120)]
        for name, mutate in (("peaks", lambda v: v["peaks"]["cognee"].update(memBytes=1)),
                             ("margins", lambda v: v["margins"].update(cognee=1)),
                             ("limits", lambda v: v["limits"].update(cognee=1)),
                             ("marks", lambda v: v.update(marks=[["BR-24", 110]])),
                             ("down", lambda v: v.update(down=[["cognee", 1, 2]]))):
            with self.subTest(name):
                self.refused("resources_summary", samples, mutate=mutate)

    def test_data_of_another_run_or_outside_the_window_is_rejected(self):
        samples = [self.item(t) for t in (100, 105, 110, 115, 120)]
        foreign = json.loads(json.dumps(samples))
        foreign[1]["runId"] = OTHER
        self.refused("resources_other_run", foreign)
        self.refused("control_file_other_run", samples, mutate=lambda v: v.update(candidateSha="b" * 40))
        self.refused("resources_outside_run_window", samples, window=(110, 120), lifecycle={"cognee": [[110, 120]]})


class ResourceCheckCLI(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        # Use the real CLI and Git status with a disposable reviewed control checkout.
        self.checkout = self.root / "checkout"
        self.control_root = shutil.copytree(here, self.checkout / "deploy" / "cognee",
                                            ignore=shutil.ignore_patterns("__pycache__"))
        topology_ts = self.checkout / "src" / "temporal" / "topology.ts"
        topology_ts.parent.mkdir(parents=True)
        shutil.copyfile(here.parent.parent / "src" / "temporal" / "topology.ts", topology_ts)
        self.git("init", "--quiet")
        self.snapshot_checkout()
        evidence = self.root / "gate0-evidence"
        evidence.mkdir()
        (evidence / "run.json").write_text(json.dumps({"id": "fixture", "host": "mini", "sha": SHA, "pins": {}}))
        for phase in "abcde":
            (evidence / f"{phase}.json").write_text(json.dumps({"status": "MEASURED", "metrics": {}}))
        self.report_path = evidence / "report.md"
        with self.report_path.open("wb") as report:
            subprocess.run([sys.executable, "-IB", self.control_root / "gate0.py", "--run", evidence, "report"],
                           stdout=report, check=True)
        self.report_digest = hashlib.sha256(self.report_path.read_bytes()).hexdigest()
        head = {"version": 1, "runId": RUN, "candidateSha": SHA}
        self.topology = contract["topology"].repository_digest()
        self.control = {**head, "topologyDigest": self.topology, "window": [100, 120],
                        "monotonicWindowMs": [50000, 70000],
                        "lifecycle": {"cognee": [[105, 115]], "recorder": [[105, 115]]}, "marks": [], "down": []}
        self.cap = {"topologyDigest": self.topology,
                    "components": {name: {"cpuPct": 12.5, "memBytes": 512 * 1024 ** 2, "memLimit": 6 * 1024 ** 3}
                                   for name in self.control["lifecycle"]},
                    "stageMaxMs": {"ingest": 2000, "rebuild": 3000}}
        self.samples = [Resources.item(at, present=100 < at < 120, components=self.control["lifecycle"])
                        for at in (100, 105, 110, 115, 120)]
        for item in self.samples:
            item["mono"] = item["at"] - 50
        self.samples[2]["error"] = "sampler_read_failed"
        self.events = [{**head, "stage": stage, "event": edge, "monoMs": tick}
                       for stage, edge, tick in (("ingest", "start", 56000), ("ingest", "end", 58000),
                                                 ("rebuild", "start", 61000), ("rebuild", "end", 64000))]

    def git(self, *args):
        subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false",
                        "-c", "user.name=Test", "-c", "user.email=test@example.test", *args],
                       cwd=self.checkout, capture_output=True, check=True)

    def snapshot_checkout(self):
        self.git("add", ".")
        self.git("commit", "--quiet", "--allow-empty", "-m", "Fixture control")

    def write_cap(self, approve=True, approval_overrides=None, decision_change=None):
        raw = json.dumps(self.cap).encode()
        (self.root / "cap.json").write_bytes(raw)
        if approve:
            registry_path = self.control_root / "owner-decisions.json"
            registry = json.loads(registry_path.read_text())
            record = "2026-12-04 FIXTURE-BR24 approves the BR-24 resource cap."
            decision = {"id": "FIXTURE-BR24", "source": "decisions-log", "date": "2026-12-04",
                        "signer": "Owner", "authorizes": {"rows": ["BR-24", "BR-25"]}, "record": record,
                        "record_sha256": hashlib.sha256(record.encode()).hexdigest()}
            if decision_change is not None:
                decision_change(decision)
            registry["decisions"] = [entry for entry in registry["decisions"] if entry["id"] != decision["id"]]
            registry["decisions"].append(decision)
            registry["br24CapApprovals"] = {hashlib.sha256(raw).hexdigest(): {
                "topologyDigest": self.topology, "gate0ReportSha256": self.report_digest,
                "ownerDecisionRef": "decisions-log 2026-12-04 FIXTURE-BR24", **(approval_overrides or {}),
            }}
            registry_path.write_text(json.dumps(registry))
            self.snapshot_checkout()

    def run_check(self, status=0, message="", *, report=True):
        (self.root / "samples.jsonl").write_text("".join(json.dumps(item) + "\n" for item in self.samples))
        (self.root / "control.json").write_text(json.dumps(self.control))
        (self.root / "stages.json").write_text(json.dumps(self.events))
        result = subprocess.run([sys.executable, "-IB", self.control_root / "sampler.py", "check", RUN, SHA,
                                 "samples.jsonl", "control.json", "stages.json", "cap.json",
                                 *(["--gate0-report", self.report_path] if report else [])],
                                cwd=self.root, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, status, result.stderr)
        self.assertIn(message, result.stderr)
        if status:
            self.assertEqual(result.stdout, "")
        else:
            return json.loads(result.stdout)

    def test_exact_caps_and_ten_seconds_between_successful_reads(self):
        self.write_cap()
        receipt = self.run_check()
        self.assertEqual(receipt["peaks"], {name: {"cpuPct": 12.5, "memBytes": 536870912}
                                           for name in ("cognee", "recorder")})
        self.assertEqual(receipt["stageElapsedMs"], {"ingest": 2000, "rebuild": 3000})
        self.assertEqual(receipt["capSha256"], hashlib.sha256((self.root / "cap.json").read_bytes()).hexdigest())
        self.assertEqual(receipt["gate0ReportSha256"], self.report_digest)
        metadata = {"topologyDigest": self.topology, "capSha256": receipt["capSha256"],
                    "gate0ReportSha256": self.report_digest,
                    "stageElapsedMs": self.cap["stageMaxMs"]}
        self.replay(receipt, metadata)
        for key, changed in (("capSha256", "f" * 64), ("stageElapsedMs", {"ingest": 1999, "rebuild": 3000})):
            with self.subTest(key=key), self.assertRaises(Refused) as caught:
                self.replay({**receipt, key: changed}, metadata)
            self.assertEqual(caught.exception.code, "resources_receipt_metadata")

    def replay(self, receipt, metadata=None):
        limits = {name: budget["memLimit"] for name, budget in self.cap["components"].items()}
        contract["validate_resources"](receipt, RUN, SHA, self.control["window"], self.control["lifecycle"],
                                       limits, self.control["marks"], self.control["down"], caps=self.cap,
                                       monotonic_window_ms=self.control["monotonicWindowMs"], receipt_metadata=metadata)

    def test_replay_requires_metadata_and_enforces_stage_caps(self):
        self.write_cap()
        receipt = self.run_check()
        with self.assertRaises(Refused) as caught:
            self.replay(receipt)
        self.assertEqual(caught.exception.code, "resources_receipt_metadata")
        metadata = {key: receipt[key] for key in ("topologyDigest", "capSha256", "gate0ReportSha256", "stageElapsedMs")}
        for stage in ("ingest", "rebuild"):
            with self.subTest(stage=stage):
                over_cap = {**metadata, "stageElapsedMs": {
                    **metadata["stageElapsedMs"], stage: self.cap["stageMaxMs"][stage] + 1}}
                with self.assertRaises(contract["ResourceRefused"]) as caught:
                    self.replay({**receipt, **over_cap}, over_cap)
                self.assertEqual(caught.exception.code, "resources_cap_exceeded")
                self.assertIn(f"{stage} measured=", str(caught.exception))

    def test_recorder_peak_survives_a_later_inspect_failure(self):
        self.write_cap()
        self.control["lifecycle"]["cognee"] = [[105, 109]]
        self.samples[3]["containers"]["cognee"] = {"present": False}
        recorder_id, cognee_id = "b2" * 32, "a1" * 32
        recorder = container(RUN, cid=recorder_id)
        recorder["Config"]["Labels"][sampler.SERVICE_LABEL] = "recorder"

        for stderr in (f"Error: No such object: {cognee_id}\n", "Cannot connect to the Docker daemon\n"):
            with self.subTest(stderr=stderr):
                def runner(argv, **_):
                    if argv[1] == "ps":
                        return subprocess.CompletedProcess(argv, 0, stdout=f"{recorder_id}\n{cognee_id}\n")
                    if argv[1] == "stats":
                        row = {"ID": recorder_id, "CPUPerc": "12.5%", "MemUsage": "536870913B / 6GiB"}
                        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(row) + "\n")
                    if argv[-1] == recorder_id:
                        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(recorder))
                    return subprocess.CompletedProcess(argv, 1, stderr=stderr)

                self.samples[2] = sampler.sample(RUN, SHA, self.control["lifecycle"],
                                                 read=lambda args: sampler.docker_read(args, runner),
                                                 wall=lambda: 110, clock=lambda: 60)
                self.run_check(1, "recorder.memBytes measured=536870913 bytes, cap=536870912 bytes")

    def test_each_component_metric_and_stage_enforces_its_own_cap(self):
        self.write_cap()
        entry = self.samples[1]["containers"]["recorder"]
        for metric, measured, diagnostic in (
                ("memBytes", 536870913, "recorder.memBytes measured=536870913 bytes, cap=536870912 bytes"),
                ("cpuPct", 13.5, "recorder.cpuPct measured=13.5 %, cap=12.5 %")):
            with self.subTest(metric=metric):
                original = entry[metric]
                entry[metric] = measured
                self.run_check(1, diagnostic)
                entry[metric] = original
        for index, stage, cap in ((1, "ingest", 2000), (3, "rebuild", 3000)):
            with self.subTest(stage=stage):
                self.events[index]["monoMs"] += 1
                self.run_check(1, f"{stage} measured={cap + 1} ms, cap={cap} ms")
                self.events[index]["monoMs"] -= 1

    def test_independent_edges_and_elapsed_gap(self):
        self.write_cap()
        self.samples[3]["mono"] += 0.001
        self.run_check(1, "resources_gap: 10001 ms between successful reads")
        self.samples[3]["mono"] -= 0.001
        for index in (0, -1):
            with self.subTest(index=index):
                self.samples[index]["error"] = "sampler_read_failed"
                self.run_check(1, "resources_window_coverage")
                del self.samples[index]["error"]

    def test_identity_lifecycle_and_stage_events(self):
        self.write_cap()
        item = self.samples[1]
        for key, foreign in (("runId", OTHER), ("candidateSha", "a" * 39)):
            with self.subTest(key=key):
                original = item[key]
                item[key] = foreign
                self.run_check(1, "resources_other_run")
                item[key] = original
        entries = item["containers"]
        recorder = entries.pop("recorder")
        entries["unapproved"] = recorder
        self.run_check(1, "resources_inventory")
        entries["recorder"] = entries.pop("unapproved")
        entries["recorder"] = {"present": False}
        self.run_check(1, "resources_component_missing: recorder")
        entries["recorder"] = recorder
        self.control["lifecycle"]["recorder"].append([116, 118])
        self.run_check(1, "recorder lifecycle interval")
        self.control["lifecycle"]["recorder"].pop()

        last = self.events.pop()
        self.run_check(1, "resources_stage_events_missing_or_extra")
        self.events.append(last)
        self.events[0], self.events[1] = self.events[1], self.events[0]
        self.run_check(1, "expected ingest start")
        self.events[0], self.events[1] = self.events[1], self.events[0]
        last["candidateSha"] = "b" * 40
        self.run_check(1, "control_file_other_run")

    def test_missing_unapproved_or_mismatched_cap_blocks(self):
        self.run_check(2, "BLOCKED: resources_cap_or_owner_approval_missing")
        self.write_cap(approve=False)
        self.run_check(2, "BLOCKED: resources_cap_or_owner_approval_missing")
        self.write_cap(approval_overrides={"gate0ReportSha256": None})
        self.run_check(2, "BLOCKED: resources_cap_owner_approval_unverified")
        self.write_cap()
        self.control["topologyDigest"] = "e" * 64
        self.run_check(2, "BLOCKED: resources_cap_owner_approval_unverified")
        self.control["topologyDigest"] = self.topology
        del self.cap["stageMaxMs"]["rebuild"]
        self.write_cap(approve=False)
        self.run_check(2, "BLOCKED: resources_cap_owner_approval_unverified")
        self.write_cap()
        self.run_check(2, "BLOCKED: resources_cap_thresholds_missing_or_invalid")

    def test_cap_requires_a_verified_br24_owner_decision(self):
        for name, change in (
                ("missing signer", lambda decision: decision.pop("signer")),
                ("missing record", lambda decision: decision.pop("record")),
                ("edited record", lambda decision: decision.update(record=decision["record"] + " edited")),
                ("wrong scope", lambda decision: decision.update(authorizes={"rows": ["BR-23"]}))):
            with self.subTest(name=name):
                self.write_cap(decision_change=change)
                self.run_check(2, "BLOCKED: resources_cap_owner_approval_unverified")

    def test_gate0_report_must_exist_and_match_the_approved_digest(self):
        self.write_cap(approval_overrides={"gate0ReportSha256": "e" * 64})
        self.run_check(2, "BLOCKED: resources_gate0_report_digest_mismatch")
        self.write_cap()
        self.run_check(2, "BLOCKED: resources_gate0_report_missing", report=False)
        self.report_path.unlink()
        self.run_check(2, "BLOCKED: resources_gate0_report_missing")

    def test_checkout_must_be_clean(self):
        self.write_cap()
        stray = self.checkout / "untracked"
        stray.touch()
        self.run_check(2, "Use a clean checkout at the reviewed SHA")
        stray.unlink()
        registry = self.control_root / "owner-decisions.json"
        registry.write_text(registry.read_text() + "\n")
        self.run_check(2, "Use a clean checkout at the reviewed SHA")

    def test_topology_digest_must_match_the_checked_out_topology(self):
        self.topology = "d" * 64
        self.control["topologyDigest"] = self.cap["topologyDigest"] = self.topology
        self.write_cap()
        self.run_check(2, "topology digest mismatch")


if __name__ == "__main__":
    unittest.main()
