"""Offline tests for C-OPS, the read-only sampler and the dormant A3 revision 2 contract."""

import json
import runpy
import tempfile
import unittest
from pathlib import Path

here = Path(__file__).resolve().parent
contract = runpy.run_path(str(here / "contract_v2.py"))
cops, sampler = contract["cops"], contract["sampler"]
Refused = cops.Refused
RUN, SHA = "brain-real-123-1", "a" * 40


def request(seq, row, op, **extra):
    return json.dumps({"v": 1, "seq": seq, "row": row, "op": op, **extra}).encode()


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

    def test_enabled_sequence_runs_journals_and_acks(self):
        self.channel.handle(request(1, "BR-09", "pause"))
        self.channel.handle(request(2, "BR-09", "unpause"))
        self.channel.handle(request(3, "BR-24", "resource-mark"))
        terminal = self.channel.seal()
        self.assertEqual(self.calls, ["pause", "unpause", "resource-mark"])
        self.assertEqual(json.loads((self.acks / "2.json").read_text()), {"seq": 2, "status": "done"})
        result = cops.verify_journal(self.journal.read_text(), RUN, SHA)
        self.assertEqual(result, {"ops": 3, "lastSeq": 3, "terminalDigest": terminal})

    def test_sequence_gap_and_replay_are_refused(self):
        self.refused(request(2, "BR-09", "pause"), "sequence_gap_or_replay")
        channel = self.channel
        self.setUp()
        self.channel.handle(request(1, "BR-09", "pause"))
        self.calls.clear()
        self.refused(request(1, "BR-09", "pause"), "sequence_gap_or_replay")
        del channel

    def test_row_schedule_quota_and_order(self):
        self.refused(request(1, "BR-01", "pause"), "row_has_no_operations")
        self.setUp()
        self.refused(request(1, "BR-09", "stop"), "operation_not_in_row_schedule")
        self.setUp()
        self.refused(request(1, "BR-09", "unpause"), "operation_out_of_order")
        self.setUp()
        self.channel.handle(request(1, "BR-24", "resource-mark"))
        self.calls.clear()
        self.refused(request(2, "BR-24", "resource-mark"), "operation_quota_exceeded")

    def test_operations_of_later_steps_are_dormant(self):
        self.refused(request(1, "BR-02", "stop"), "operation_dormant")

    def test_requests_carry_no_arguments_and_close_the_channel_when_malformed(self):
        self.refused(request(1, "BR-09", "pause", target="cognee"), "invalid_request")
        self.refused(request(2, "BR-09", "pause"), "channel_closed")
        self.setUp()
        self.refused(b"x" * 300, "invalid_request")

    def test_an_executor_failure_is_recorded_without_its_message(self):
        def boom():
            raise RuntimeError("secret detail")
        self.channel.execute["pause"] = boom
        with self.assertRaises(Refused) as caught:
            self.channel.handle(request(1, "BR-09", "pause"))
        self.assertEqual(caught.exception.code, "executor_failed")
        self.assertNotIn("secret detail", self.journal.read_text())
        self.assertEqual(json.loads((self.acks / "1.json").read_text())["status"], "failed")

    def test_journal_tamper_reorder_truncation_and_other_run_are_rejected(self):
        self.channel.handle(request(1, "BR-09", "pause"))
        self.channel.handle(request(2, "BR-09", "unpause"))
        self.channel.seal()
        lines = self.journal.read_text().splitlines()
        tampered = json.loads(lines[0])
        tampered["status"] = "refused"
        cases = {
            "journal_chain_broken": "\n".join([json.dumps(tampered), *lines[1:]]),
            "journal_not_sealed": "\n".join(lines[:-1]),
            "journal_record_shape": "\n".join([lines[0], json.dumps({"type": "op"}), *lines[2:]]),
        }
        for code, text in cases.items():
            with self.subTest(code), self.assertRaises(Refused) as caught:
                cops.verify_journal(text, RUN, SHA)
            self.assertEqual(caught.exception.code, code)
        with self.assertRaises(Refused):
            cops.verify_journal("\n".join([lines[1], lines[0], lines[2]]), RUN, SHA)
        with self.assertRaises(Refused) as caught:
            cops.verify_journal("\n".join(lines), "brain-real-999-1", SHA)
        self.assertEqual(caught.exception.code, "journal_chain_broken")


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


class Manifest(unittest.TestCase):
    def test_exactly_ten_names(self):
        names = list(contract["TEN_FILES"])
        contract["validate_manifest"](names)
        for bad, code in ((names[:-1], "manifest_missing_or_extra"), (names + ["extra.json"], "manifest_missing_or_extra"),
                          (names + [names[0]], "manifest_duplicate"), (list(contract["LEGACY_FILES"]), "manifest_missing_or_extra")):
            with self.subTest(bad), self.assertRaises(Refused) as caught:
                contract["validate_manifest"](bad)
            self.assertEqual(caught.exception.code, code)

    def test_control_file_schemas_are_closed_and_bound_to_the_run(self):
        probe = {"version": 1, "runId": RUN, "candidateSha": SHA, "fixtures": [1, 2], "probeInterval": [1.0, 2.0],
                 "detectors": {"E1": "pass", "E2": "pass", "E3": "pass", "E4": "blocked"}, "e5Ref": "b" * 64}
        temporal = {"version": 1, "runId": RUN, "candidateSha": SHA, "rows": {"BR-27": {}}, "historyDigests": ["c" * 64],
                    "scanCoverage": "all-ten-files", "verdict": "pass"}
        contract["validate_partition_probe"](probe, RUN, SHA)
        contract["validate_temporal"](temporal, RUN, SHA)
        for name, value, check in (
            ("probe other run", {**probe, "runId": "brain-real-9-1"}, "validate_partition_probe"),
            ("probe extra key", {**probe, "raw": "x"}, "validate_partition_probe"),
            ("probe detector", {**probe, "detectors": {"E1": "pass"}}, "validate_partition_probe"),
            ("temporal history", {**temporal, "historyDigests": ["nope"]}, "validate_temporal"),
            ("temporal coverage", {**temporal, "scanCoverage": "partial"}, "validate_temporal"),
            ("temporal other sha", {**temporal, "candidateSha": "b" * 40}, "validate_temporal"),
        ):
            with self.subTest(name), self.assertRaises(Refused):
                contract[check](value, RUN, SHA)


class Sampler(unittest.TestCase):
    def reader(self, running=True):
        def read(args):
            if args[0] == "stats":
                return "\n".join(json.dumps({"Name": n, "CPUPerc": "12.5%", "MemUsage": "512MiB / 6GiB"}) for n in args[5:])
            return json.dumps({"Running": running or args[-1] != "cognee", "OOMKilled": False})
        return read

    def samples(self, starts, running=lambda at: True):
        return [sampler.sample(RUN, SHA, ["cognee", "registry"], read=self.reader(running(at)), wall=lambda at=at: at,
                               clock=lambda at=at: at) for at in starts]

    def resources(self, samples, down=()):
        return sampler.build_resources(RUN, SHA, samples, {"cognee": 6 * 1024 ** 3}, [], [list(i) for i in down])

    def test_commands_are_read_only(self):
        for args in (["exec", "x", "sh"], ["kill", "x"], ["stats", "x"], ["stop", "x"], []):
            with self.subTest(args), self.assertRaises(sampler.SamplerError):
                sampler.docker_read(args, runner=lambda *a, **k: self.fail("ran a non-read-only command"))

    def test_bound_samples_within_the_run_pass_and_peaks_are_computed(self):
        value = self.resources(self.samples([100, 105, 110]))
        contract["validate_resources"](value, RUN, SHA, 100, 110, [])
        self.assertEqual(value["peaks"]["cognee"], {"memBytes": 512 * 1024 ** 2, "cpuPct": 12.5})
        self.assertEqual(value["margins"]["cognee"], 6 * 1024 ** 3 - 512 * 1024 ** 2)

    def test_data_of_another_run_or_outside_the_window_is_rejected(self):
        value = self.resources(self.samples([100, 105, 110]))
        foreign = json.loads(json.dumps(value))
        foreign["samples"][1]["runId"] = "brain-real-999-1"
        cases = {
            "resources_other_run": (foreign, 100, 110),
            "control_file_other_run": ({**value, "candidateSha": "b" * 40}, 100, 110),
            "resources_outside_run_window": (value, 101, 110),
        }
        for code, (data, start, end) in cases.items():
            with self.subTest(code), self.assertRaises(Refused) as caught:
                contract["validate_resources"](data, RUN, SHA, start, end, [])
            self.assertEqual(caught.exception.code, code)

    def test_gaps_and_outages_are_allowed_only_inside_a_journaled_cognee_interval(self):
        with self.assertRaises(Refused) as caught:
            contract["validate_resources"](self.resources(self.samples([100, 111])), RUN, SHA, 100, 111, [])
        self.assertEqual(caught.exception.code, "resources_gap")
        down = lambda at: not 104 <= at <= 106
        outage = self.resources(self.samples([100, 105, 110], down), down=[(104, 106)])
        contract["validate_resources"](outage, RUN, SHA, 100, 110, [(104, 106)])
        with self.assertRaises(Refused) as caught:
            contract["validate_resources"](self.resources(self.samples([100, 105, 110], down)), RUN, SHA, 100, 110, [])
        self.assertEqual(caught.exception.code, "resources_unjournaled_down")


if __name__ == "__main__":
    unittest.main()
