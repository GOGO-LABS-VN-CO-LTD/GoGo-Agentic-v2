"""Offline tests for the host evidence boundary."""

import copy
import hashlib
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

validator = runpy.run_path(str(Path(__file__).with_name("validate-real-evidence.py")))
IDS, MATRIX = validator["IDS"], validator["MATRIX"]
canonical, validate = validator["canonical"], validator["validate"]


# Independent access-log fixtures in the order issued by matrix.test.ts.
TRACE = {
    "BR-01": "anon deny ok",
    "BR-03": "anon deny ok deny",
    "BR-04": "anon deny ok ok ok create add cognify warm anon deny ok ok ok",
    "BR-05": "create add cognify warm anon deny ok ok ok ok",
    "BR-06": "anon deny ok ok create add cognify warm anon deny ok ok ok",
    "BR-08": "anon deny ok",
    "BR-09": "anon deny ok ok",  # paused calls never reach Cognee; up to two may land late
    "BR-11": ("create add cognify warm anon deny ok ok ok delete ok ok ok ok "
              "create add cognify warm create add cognify warm anon deny ok ok ok ok ok ok"),
    "BR-12": ("create add cognify warm anon deny ok ok ok create add cognify warm anon deny ok ok ok ok "
              "create add cognify warm anon deny ok ok ok ok"),
    "BR-13": "grant ok revoke deny ok",
    "BR-14": "ok ok",
    "BR-17": "ok ok ok ok ok ok",
    "BR-19": "anon deny ok anon deny ok register login grant anon deny ok revoke",
    "BR-23": "anon deny ok ok ok ok ok ok anon deny ok ok ok ok ok ok",
    "BR-25": "list " + " ".join(f"deny deny ownerData{n} outsiderData{n} outsiderGraph{n}" for n in range(1, 5)),
    "BR-26": "deny deny list export foreignExport visualize foreignVisualize",
    "BR-27": "register login create add cognify warm grant " + "anon deny ok ok ok " * 3 + "revoke",
    "BR-29": "anon deny ok ok",
    "BR-30": ("create create add cognify warm add cognify warm grant anon deny ok ok anon deny ok ok "
              "read write deleteGrant share ok ok share deleteGrant write read revoke"),
    "BR-31": "anon deny ok badLogin grant ok ok late revoke",
    "BR-33": ("create create add cognify warm add cognify warm grant anon deny ok ok anon deny ok ok "
              "ok ok deny ok grant2 ok revoke2 deny ok revoke"),
}
# The shared bootstrap between /brain-real/bootstrap markers.
BOOTSTRAP_TRACE = ("anonList register login " + "register login create add cognify warm " * 4
                   + "anon deny ok " + TRACE["BR-25"])
WARM_MS = 1544
REWARM_MS = 412
# Counted searches. Each one is preceded by its re-warm marker and re-warm search (Owner
# 2026-11-21, option A); `late` is a counted search the plan allows without a re-warm.
COUNTED = {"anon", "deny", "ok"}


def tokens_of(trace):
    expanded = []
    for token in trace.split():
        if token in COUNTED:
            expanded += ["mark", "rewarm"]
        expanded.append(token)
    return expanded


def rewarms_in(trace, ms=REWARM_MS):
    return [ms] * tokens_of(trace).count("rewarm")


def requests(row, trace=None):
    first = "00000000-0000-4000-8000-000000000001"
    second = first[:-1] + "2"
    permission = "/permissions/datasets/" + first + "?permission_name=read"
    another = permission.replace(first, second)
    export = "/datasets/" + first + "/export"
    visualize = "/visualize?dataset_id=" + first
    routes = {
        "anon": ("POST", "/search", 401), "deny": ("POST", "/search", 403), "ok": ("POST", "/search", 200),
        "create": ("POST", "/datasets", 200), "add": ("POST", "/add", 200), "cognify": ("POST", "/cognify", 200),
        "warm": ("POST", "/search", 200),
        "grant": ("POST", permission, 200), "revoke": ("DELETE", permission, 200),
        "grant2": ("POST", another, 200), "revoke2": ("DELETE", another, 200),
        "delete": ("DELETE", "/delete", 204), "list": ("GET", "/datasets", 200),
        "login": ("POST", "/auth/login", 200), "badLogin": ("POST", "/auth/login", 400),
        "register": ("POST", "/auth/register", 201), "export": ("GET", export, 200),
        "foreignExport": ("GET", export, 404), "visualize": ("GET", visualize, 200),
        "foreignVisualize": ("GET", visualize, 403),
    }
    routes["anonList"] = ("GET", "/datasets", 401)
    for n in range(1, 5):
        dataset = "/datasets/" + first[:-1] + str(n)
        routes[f"ownerData{n}"] = ("GET", dataset + "/data", 200)
        routes[f"outsiderData{n}"] = ("GET", dataset + "/data", 403)
        routes[f"outsiderGraph{n}"] = ("GET", dataset + "/graph", 404)
        routes[f"bareDetail{n}"] = ("GET", dataset, 403)
    for name in ("read", "write", "delete", "share"):
        route = "/permissions/principals/" + first + "/datasets?permission_name=" + name
        routes["deleteGrant" if name == "delete" else name] = ("GET", route, 200)
    routes["mark"] = ("GET", "@rewarm", 404)
    routes["rewarm"] = ("POST", "/search", 200)
    routes["late"] = ("POST", "/search", 200)
    routes["catalog"] = ("GET", "/datasets/" + first + "/data", 200)
    routes["postDelete"] = ("POST", "/delete", 200)
    return [routes[name] for name in tokens_of(trace or TRACE[row])]


def observations(row, records, warm_ms=WARM_MS, stamped=True, rewarm_ms=REWARM_MS, gaps=None):
    # Lines as `docker logs --timestamps` emits them. Each line is 10 ms after the previous one,
    # except a warm-up response, which arrives warm_ms after its cognify response.
    clock = [1_795_000_000_000.0]

    def access(method, target, status, gap=10.0):
        clock[0] += gap
        stamp = ""
        if stamped:
            whole, fraction = divmod(round(clock[0] * 1_000_000), 1_000_000_000)
            moment = validator["datetime"].fromtimestamp(whole, validator["timezone"].utc)
            stamp = moment.strftime("%Y-%m-%dT%H:%M:%S") + f".{fraction:09d}Z "
        return stamp + f'INFO:     172.18.0.4:30123 - "{method} {target} HTTP/1.1" {status}'

    lines = [access("GET", f"/brain-real/{row}/begin", 404)]
    previous = None
    for index, record in enumerate(records):
        method, route, status = record
        warm = previous is not None and previous[:2] == ("POST", "/cognify") and route == "/search"
        rewarm = previous is not None and previous[1] == "@rewarm" and route == "/search"
        target = f"/brain-real/{row}/rewarm" if route == "@rewarm" else "/api/v1" + route
        gap = warm_ms if warm else rewarm_ms if rewarm else 10.0
        lines.append(access(method, target, status, (gaps or {}).get(index, gap)))
        previous = record
    lines.append(access("GET", f"/brain-real/{row}/end", 404))
    return validator["observe"](lines)


class OrderedRequests(unittest.TestCase):
    def check(self, row, records, paused=True, gaps=None):
        details = {"providerStatus": 403, "firstStatus": 403}
        validator["corroborate"](row, details, observations(row, records, gaps=gaps)[row], paused, 1000)

    def test_each_required_request_and_status(self):
        for row in TRACE:
            records = requests(row)
            self.check(row, records)
            for i, (method, path, status) in enumerate(records):
                for change in ([], [(method, path, 500)], [("POST" if method == "GET" else "GET", path, status)],
                               [(method, "/wrong-route", status)]):
                    with self.subTest(row=row, index=i, change=change), self.assertRaises(ValueError):
                        self.check(row, records[:i] + change + records[i + 1:])

    def test_wired_activity_row_details(self):
        valid = {
            "BR-27": {"outcomes": ["ok", "denied", "denied", "denied", "ok", "denied", "ok"], "searchCalls": 3,
                      "deniedProviderCalls": 0, "harness": "mock_activity_environment"},
        }
        wrong = {"BR-27": ("deniedProviderCalls", 1)}
        with self.assertRaises(ValueError):
            validator["validate_details"]("BR-27", {**valid["BR-27"], "harness": "temporal_server"})
        for row in ("BR-07", "BR-10", "BR-28"):
            with self.subTest(row=row), self.assertRaises(ValueError):
                validator["validate_details"](row, {"outcomes": ["ok"], "searchCalls": 1})
        for row, details in valid.items():
            validator["validate_details"](row, details)
            key, value = wrong[row]
            with self.subTest(row=row), self.assertRaises(ValueError):
                validator["validate_details"](row, {**details, key: value})

    def test_each_cognify_needs_exactly_one_warmup(self):
        for row in [row for row in TRACE if "cognify" in TRACE[row]]:
            tokens = tokens_of(TRACE[row])
            records = requests(row)
            index = tokens.index("warm")
            with self.subTest(row=row, change="missing"), self.assertRaises(ValueError):
                self.check(row, records[:index] + records[index + 1:])
            with self.subTest(row=row, change="extra"), self.assertRaises(ValueError):
                self.check(row, records[:index + 1] + [records[index]] + records[index + 1:])
            with self.subTest(row=row, change="denied"), self.assertRaises(ValueError):
                self.check(row, records[:index] + [("POST", "/search", 403)] + records[index + 1:])

    def test_outsider_reads_use_the_real_dataset_routes(self):
        records = requests("BR-25")
        tokens = tokens_of(TRACE["BR-25"])
        for token, leak in (("outsiderData2", ("GET", "/datasets/00000000-0000-4000-8000-000000000002/data", 200)),
                            ("outsiderGraph3", ("GET", "/datasets/00000000-0000-4000-8000-000000000003/graph", 200)),
                            ("outsiderData1", requests(None, "bareDetail1")[0]),
                            ("ownerData4", ("GET", "/datasets/00000000-0000-4000-8000-000000000004/data", 404))):
            changed = list(records)
            changed[tokens.index(token)] = leak
            with self.subTest(token=token), self.assertRaises(ValueError):
                self.check("BR-25", changed)

    def test_reordering_grant_and_revoke_rejects_pass(self):
        records = requests("BR-13")
        records[0], records[2] = records[2], records[0]
        with self.assertRaises(ValueError):
            self.check("BR-13", records)

    def test_search_order_and_reported_denial(self):
        records = requests("BR-03")
        records[-1] = (*records[-1][:2], 404)
        with self.assertRaises(ValueError):
            self.check("BR-03", records)
        records = requests("BR-08")
        with self.assertRaises(ValueError):
            self.check("BR-08", list(reversed(records)))

    def test_distinct_datasets_and_permissions(self):
        for row, original, duplicate in (("BR-25", "outsiderData3", "outsiderData2"), ("BR-30", "read", "write")):
            records = requests(row)
            tokens = tokens_of(TRACE[row])
            records[tokens.index(original)] = records[tokens.index(duplicate)]
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.check(row, records)

    def test_optional_provider_traffic_is_bounded_and_ordered(self):
        records = requests("BR-09")
        for late in ("", "late ", "late late "):
            self.check("BR-09", requests(None, "anon deny ok " + late + "ok"))
        with self.assertRaises(ValueError):
            self.check("BR-09", records, paused=False)
        for invalid in ("anon deny ok late late late ok", "anon deny ok ok late",
                        "anon deny ok late"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.check("BR-09", requests(None, invalid))
        # A denied wired turn makes no provider call; an extra search in BR-27 fails.
        with self.assertRaises(ValueError):
            self.check("BR-27", requests("BR-27")[:-1] + [requests("BR-27")[-2], requests("BR-27")[-1]])
        trace = TRACE["BR-11"]
        for after in ("ok ok late ok ok", "ok ok ok ok late", "ok ok late ok ok late"):
            self.check("BR-11", requests(None, trace.replace("delete ok ok ok ok", "catalog postDelete " + after)))
        for invalid in ("ok ok late late ok ok", "late ok ok ok ok", "ok ok ok ok late late"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.check("BR-11", requests(None, trace.replace("delete ok ok ok ok", "delete " + invalid)))
        with self.assertRaises(ValueError):
            self.check("BR-11", requests("BR-11") + requests("BR-11")[-1:])

    def test_deadlines_at_plan_named_exceptions(self):
        for row, trace in (("BR-31", TRACE["BR-31"]),
                           ("BR-11", TRACE["BR-11"].replace("delete ok ok", "delete ok ok late"))):
            with self.subTest(row=row):
                records = requests(None, trace)
                index = tokens_of(trace).index("late")
                self.check(row, records, gaps={index: 1000})
                with self.assertRaises(ValueError):
                    self.check(row, records, gaps={index: 1001})

        trace = "anon deny ok late late ok"
        records = requests(None, trace)
        first = tokens_of(trace).index("late")
        gaps = {first: 1500, first + 1: 1500}
        self.check("BR-09", records, gaps=gaps)
        with self.assertRaises(ValueError):
            self.check("BR-09", records, gaps={**gaps, len(records) - 1: 1001})

    def test_each_counted_search_has_exactly_one_rewarm(self):
        # Owner 2026-11-21 (option A): one re-warm right before each counted search, never counted.
        for row in TRACE:
            tokens = tokens_of(TRACE[row])
            records = requests(row)
            if "mark" not in tokens:
                continue
            self.check(row, records)  # the correctly re-warmed trace passes
            index = tokens.index("mark")
            variants = {
                "missing re-warm": records[:index] + records[index + 2:],
                "missing marker": records[:index] + records[index + 1:],
                "missing re-warm search": records[:index + 1] + records[index + 2:],
                "two re-warms": records[:index + 2] + records[index:index + 2] + records[index + 2:],
                # The re-warm stands in for the counted search: the counted search itself is absent.
                "re-warm counted toward verdict": records[:index + 2] + records[index + 3:],
                "re-warm denied": records[:index + 1] + [("POST", "/search", 403)] + records[index + 2:],
                "marker after re-warm": records[:index] + [records[index + 1], records[index]] + records[index + 2:],
                "unpaired extra re-warm at end": records + records[index:index + 2],
            }
            for name, changed in variants.items():
                with self.subTest(row=row, change=name), self.assertRaises(ValueError):
                    self.check(row, changed)

    def test_rewarm_marker_only_inside_its_own_window(self):
        def access(request, status="404 Not Found"):
            return f'INFO:     172.18.0.4:30123 - "{request} HTTP/1.1" {status}\n'
        begin, end = access("GET /brain-real/BR-01/begin"), access("GET /brain-real/BR-01/end")
        observe = validator["observe"]
        self.assertEqual(observe([begin, access("GET /brain-real/BR-01/rewarm"), end]),
                         {"BR-01": [("GET", "rewarm", 404, None)]})
        for invalid in ([access("GET /brain-real/BR-01/rewarm"), begin, end],
                        [begin, end, access("GET /brain-real/BR-01/rewarm")],
                        [begin, access("GET /brain-real/BR-03/rewarm"), end],
                        [access("GET /brain-real/bootstrap/rewarm")]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                observe(invalid)


class Receipts(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.runtime = Path(self.temp.name, "runtime")
        self.evidence = Path(self.temp.name, "evidence")
        self.runtime.mkdir()
        self.evidence.mkdir()
        self.receipts = self.runtime / "receipts.jsonl"
        self.tap = self.evidence / "tap.log"
        self.run_id = "brain-real-123-1"
        self.sha = "a" * 40
        self.image = "b" * 64
        self.openapi = "c" * 64
        harness = Path(self.temp.name, "matrix.test.ts")
        harness.write_bytes(b"// synthetic harness for receipt validation\n")
        self.harness = harness
        self.inputs = validator["input_digests"](Path(__file__).resolve().parents[2], harness)
        pins, size = self.inputs
        self.observations = {**observations("bootstrap", requests(None, BOOTSTRAP_TRACE)),
                             **observations("BR-06", requests("BR-06"))}
        fixture = pins["fixtureManifestDigest"]
        metadata = {
            "runId": self.run_id, "candidateSha": self.sha, "matrixDigest": MATRIX["matrixDigest"],
            "fixtureManifestDigest": fixture, "harnessDigest": pins["harnessDigest"], "timestamp": "2026-11-21T04:00:00.000Z",
            "versions": {"cognee": "1.6.10", "api": "1.0.0", "adapter": 1, "port": 1, "imageDigest": self.image,
                         "openApiDigest": self.openapi, "postgresImage": validator["PG_IMAGE"], "node": "v22.22.2"},
        }
        self.entries = [{**metadata, "event": "run_start", "input": {
            "partitions": validator["PARTITIONS"], "fixtureCount": size, "bootstrapWarmupMs": [WARM_MS] * 4,
            "bootstrapRewarmMs": rewarms_in(BOOTSTRAP_TRACE),
        }}]
        tap_lines = []
        for index, (row, plan) in enumerate(IDS.items(), 1):
            if row in validator["LANE_C"]:
                status, actual, tag = "LANE_C", "outside_lane_b", "ok"
            elif row == "BR-06":
                status, tag = "PASS", "ok"
                actual = {"protectedReads": 0, "outcome": "unverified", "before": fixture, "after": fixture,
                          "verified": 1, "verifiedDigest": fixture, "omitted": 2, "reasons": ["denied", "unverified"],
                          "warmupMs": [1544], "rewarmMs": rewarms_in(TRACE["BR-06"])}
            else:
                status, actual, tag = "FAIL", "bootstrap_or_provider_contract_failed", "not ok"
            proof = {"id": row, "input": {"fixtureManifestDigest": fixture, "scenario": plan}, "expected": plan,
                     "actual": actual, "status": status}
            self.entries.append({**metadata, **proof, "scope": "synthetic-lane-b",
                                 "artifactDigest": hashlib.sha256(canonical(proof).encode()).hexdigest()})
            tap_lines.append(f"    {tag} {index} - {row}")
        self.tap.write_text("\n".join(tap_lines) + "\n")

    def verify(self, successful=False):
        fd = os.open(self.runtime, os.O_RDONLY | os.O_DIRECTORY)
        try:
            validate(fd, self.evidence, self.run_id, self.sha, self.image, self.openapi, 4000, successful,
                     self.inputs, self.observations, False, 1000)
        finally:
            os.close(fd)

    def write_receipts(self):
        self.receipts.write_text("".join(canonical(entry) + "\n" for entry in self.entries))

    def test_complete_failed_run_exports_validated_receipts(self):
        self.write_receipts()
        self.verify()
        self.assertEqual(self.tap.read_text().count("# receipt "), 34)

    def test_driver_collects_tmpfs_receipts_for_validator(self):
        self.write_receipts()
        self.runtime.joinpath("unrelated").write_text("private")
        collected = Path(self.temp.name, "collected")
        collected.mkdir()
        docker = Path(self.temp.name, "docker")
        docker.write_text('#!/bin/sh\n'
                          '[ "$1 $2 $3 $4 $5 $6" = "exec -i --workdir /work suite node" ] || exit 9\n'
                          'shift 6\nexec node "$@"\n')
        docker.chmod(0o755)

        def collect():
            return subprocess.run(
                ["bash", Path(__file__).with_name("collect-suite-evidence.sh"), "suite", collected],
                cwd=self.runtime, env={**os.environ, "PATH": self.temp.name + ":" + os.environ["PATH"]},
                capture_output=True, check=False)

        result = collect()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(p.name for p in collected.iterdir()), ["receipts.jsonl"])
        source = self.runtime
        rebuild = source / "rebuild-time.json"
        timing = {"runId": self.run_id, "fixtureManifestDigest": self.inputs[0]["fixtureManifestDigest"],
                  "elapsedMs": 42, "budgetMs": 4000, "status": "measured"}
        rebuild.write_text(canonical(timing))
        self.assertEqual(collect().returncode, 0)
        self.runtime = collected
        self.verify()
        self.assertEqual(self.tap.read_text().count("# receipt "), 34)
        self.assertEqual((self.evidence / rebuild.name).read_text(), canonical(timing) + "\n")
        self.runtime = source
        rebuild.unlink()
        rebuild.symlink_to(self.receipts)
        self.assertNotEqual(collect().returncode, 0)
        rebuild.unlink()
        rebuild.write_bytes(b'x' * 2049)
        self.assertNotEqual(collect().returncode, 0)

    def test_warmup_durations_are_recorded(self):
        row = next(i for i, entry in enumerate(self.entries) if entry.get("id") == "BR-06")

        def mutate(change):
            entries = copy.deepcopy(self.entries)
            change(entries)
            for entry in entries[1:]:
                proof = {key: entry[key] for key in ("id", "input", "expected", "actual", "status")}
                entry["artifactDigest"] = hashlib.sha256(canonical(proof).encode()).hexdigest()
            return entries

        cases = {
            "row warm-up missing": lambda e: e[row]["actual"].pop("warmupMs"),
            "row warm-up count": lambda e: e[row]["actual"].__setitem__("warmupMs", [1544, 9]),
            "row warm-up not a duration": lambda e: e[row]["actual"].__setitem__("warmupMs", ["1544"]),
            "row warm-up beyond bound": lambda e: e[row]["actual"].__setitem__("warmupMs", [60_000]),
            "bootstrap warm-ups missing": lambda e: e[0]["input"].pop("bootstrapWarmupMs"),
            "bootstrap warm-ups too many": lambda e: e[0]["input"].__setitem__("bootstrapWarmupMs", [1] * 5),
            "row re-warms missing": lambda e: e[row]["actual"].pop("rewarmMs"),
            "row re-warm count short": lambda e: e[row]["actual"]["rewarmMs"].pop(),
            "row re-warm count long": lambda e: e[row]["actual"]["rewarmMs"].append(REWARM_MS),
            "row re-warm not a duration": lambda e: e[row]["actual"]["rewarmMs"].__setitem__(0, "412"),
            "row re-warm beyond bound": lambda e: e[row]["actual"]["rewarmMs"].__setitem__(0, 60_000),
            "bootstrap re-warms missing": lambda e: e[0]["input"].pop("bootstrapRewarmMs"),
            "bootstrap re-warm count short": lambda e: e[0]["input"]["bootstrapRewarmMs"].pop(),
        }
        for name, change in cases.items():
            with self.subTest(name):
                self.entries, original = mutate(change), self.entries
                try:
                    self.write_receipts()
                    with self.assertRaises(ValueError):
                        self.verify()
                finally:
                    self.entries = original
        # A failed bootstrap may record fewer warm-ups, but then no row may pass.
        self.entries[0]["input"]["bootstrapWarmupMs"] = [1544]
        self.write_receipts()
        with self.assertRaises(ValueError):
            self.verify()
        self.entries = mutate(lambda e: e[row].update(status="FAIL", actual="bootstrap_or_provider_contract_failed"))
        self.tap.write_text(self.tap.read_text().replace(f"    ok {row} - BR-06", f"    not ok {row} - BR-06"))
        self.write_receipts()
        self.verify()

    def test_bootstrap_trace_has_one_warmup_per_partition_and_no_other_search(self):
        tokens = tokens_of(BOOTSTRAP_TRACE)
        records = requests(None, BOOTSTRAP_TRACE)
        first_warm = tokens.index("warm")
        variants = {
            "missing partition warm-up": records[:first_warm] + records[first_warm + 1:],
            "extra unmeasured search": records[:first_warm + 1] + [("POST", "/search", 200)] + records[first_warm + 1:],
            "warm-up denied": records[:first_warm] + [("POST", "/search", 403)] + records[first_warm + 1:],
        }
        self.write_receipts()
        for name, changed in variants.items():
            with self.subTest(name):
                self.observations = {**observations("bootstrap", changed), **observations("BR-06", requests("BR-06"))}
                with self.assertRaises(ValueError):
                    self.verify()
        with self.subTest("no bootstrap trace"):
            self.observations = observations("BR-06", requests("BR-06"))
            with self.assertRaises(ValueError):
                self.verify()

    def test_warmup_durations_match_control_timing(self):
        self.write_receipts()
        bootstrap = requests(None, BOOTSTRAP_TRACE)
        cases = {
            # The candidate claims 1544 ms; the daemon timestamps show otherwise.
            "row warm-up shorter than claimed": (WARM_MS, 1),
            "bootstrap warm-up shorter than claimed": (1, WARM_MS),
            "row warm-up longer than claimed": (WARM_MS, WARM_MS + 251),
        }
        for name, (bootstrap_ms, row_ms) in cases.items():
            with self.subTest(name):
                self.observations = {**observations("bootstrap", bootstrap, bootstrap_ms),
                                     **observations("BR-06", requests("BR-06"), row_ms)}
                with self.assertRaises(ValueError):
                    self.verify()
        # Re-warms are timed from their marker line to their search line, like the warm-ups.
        for name, (bootstrap_ms, row_ms) in {"row re-warm longer than claimed": (REWARM_MS, REWARM_MS + 251),
                                             "row re-warm shorter than claimed": (REWARM_MS, 1),
                                             "bootstrap re-warm longer than claimed": (REWARM_MS + 400, REWARM_MS)}.items():
            with self.subTest(name):
                self.observations = {**observations("bootstrap", bootstrap, rewarm_ms=bootstrap_ms),
                                     **observations("BR-06", requests("BR-06"), rewarm_ms=row_ms)}
                with self.assertRaises(ValueError):
                    self.verify()
        for row_ms in (REWARM_MS - 80, REWARM_MS + 200):
            self.observations = {**observations("bootstrap", bootstrap),
                                 **observations("BR-06", requests("BR-06"), rewarm_ms=row_ms)}
            self.verify()
        with self.subTest("unstamped log"):
            self.observations = {**observations("bootstrap", bootstrap, stamped=False),
                                 **observations("BR-06", requests("BR-06"), stamped=False)}
            with self.assertRaises(ValueError):
                self.verify()
        # Within the tolerance both directions pass.
        for row_ms in (WARM_MS - 200, WARM_MS + 200):
            self.observations = {**observations("bootstrap", bootstrap), **observations("BR-06", requests("BR-06"), row_ms)}
            self.verify()

    def test_counted_search_deadline_uses_its_own_control_timestamp(self):
        self.write_receipts()
        for row, trace in (("BR-06", TRACE["BR-06"]), ("bootstrap", BOOTSTRAP_TRACE)):
            records = requests(None, trace)
            for token in ("anon", "deny", "ok"):
                index = tokens_of(trace).index(token)
                for elapsed in (1000, 1001, 1500, -1):
                    with self.subTest(row=row, token=token, elapsed=elapsed):
                        self.observations.update(observations(row, records, gaps={index: elapsed}))
                        if elapsed == 1000:
                            self.verify()
                        else:
                            with self.assertRaises(ValueError):
                                self.verify()
            self.observations.update(observations(row, records))
            events = self.observations[row]
            index = tokens_of(trace).index("ok")
            events[index] = (*events[index][:3], None)
            with self.subTest(row=row, timestamp="missing"), self.assertRaises(ValueError):
                self.verify()
            self.observations.update(observations(row, records))

    def test_missing_receipts_are_rejected(self):
        with self.assertRaises(FileNotFoundError):
            self.verify()

    def test_duplicate_id_is_rejected_even_with_correct_line_count(self):
        self.entries[-1] = self.entries[-2]
        self.write_receipts()
        with self.assertRaises(ValueError):
            self.verify()

    def test_mismatched_run_sha_or_matrix_is_rejected(self):
        for key in ("runId", "candidateSha", "matrixDigest"):
            with self.subTest(key=key):
                original = self.entries[1][key]
                self.entries[1][key] = "0" * len(original)
                self.write_receipts()
                with self.assertRaises(ValueError):
                    self.verify()
                self.entries[1][key] = original

    def test_unexpected_nested_fields_never_enter_tap(self):
        proof = self.entries[6]
        proof["actual"]["credential"] = "synthetic-private-marker"
        self.write_receipts()
        with self.assertRaises(ValueError):
            self.verify()
        self.assertNotIn("synthetic-private-marker", self.tap.read_text())

    def test_failed_rows_cannot_satisfy_success(self):
        self.write_receipts()
        with self.assertRaises(ValueError):
            self.verify(successful=True)

    def test_zero_search_br30_cannot_pass(self):
        with self.assertRaises(ValueError):
            validator["validate_details"]("BR-30", {"searchCalls": 0, "verified": 0})

    def test_control_pins_reject_consistently_rewritten_metadata(self):
        for field in ("fixtureManifestDigest", "harnessDigest"):
            with self.subTest(field=field):
                original = copy.deepcopy(self.entries)
                for entry in self.entries:
                    entry[field] = "0" * 64
                    if "id" in entry and field == "fixtureManifestDigest":
                        entry["input"][field] = entry[field]
                        fields = {key: entry[key] for key in ("id", "input", "expected", "actual", "status")}
                        entry["artifactDigest"] = hashlib.sha256(canonical(fields).encode()).hexdigest()
                self.write_receipts()
                with self.assertRaises(ValueError):
                    self.verify()
                self.entries = original

    def test_hosted_authorization_digest_must_match_candidate_harness(self):
        expected = self.inputs[0]["harnessDigest"]
        self.assertEqual(validator["input_digests"](Path(__file__).resolve().parents[2], self.harness, expected), self.inputs)
        with self.assertRaises(ValueError):
            validator["input_digests"](Path(__file__).resolve().parents[2], self.harness, "0" * 64)

    def test_pass_requires_matching_control_observations(self):
        self.write_receipts()
        for observation in ({}, observations("BR-06", requests("BR-06")[:-1])):
            self.observations = observation
            with self.assertRaises(ValueError):
                self.verify()

    def test_pass_receipts_need_grant_revoke_and_all_outsider_reads(self):
        for row, actual in (("BR-13", {"firstSearchMs": 1, "firstStatus": 403, "warmupMs": [],
                                       "rewarmMs": rewarms_in(TRACE["BR-13"])}),
                            ("BR-25", {"partitions": 4, "modes": validator["MODES"], "warmupMs": [],
                                       "rewarmMs": rewarms_in(TRACE["BR-25"])})):
            index = int(row[3:])
            entry = self.entries[index]
            entry.update(status="PASS", actual=actual)
            proof = {key: entry[key] for key in ("id", "input", "expected", "actual", "status")}
            entry["artifactDigest"] = hashlib.sha256(canonical(proof).encode()).hexdigest()
            self.write_receipts()
            self.tap.write_text(self.tap.read_text().replace(f"not ok {index} - {row}", f"ok {index} - {row}"))
            records = requests(row)
            self.observations.update(observations(row, records))
            self.verify()
            for i, (_, path, _) in enumerate(records):
                if path not in ("/search", "@rewarm"):
                    with self.subTest(row=row, index=i), self.assertRaises(ValueError):
                        self.observations.update(observations(row, records[:i] + records[i + 1:]))
                        self.verify()
            self.observations.update(observations(row, records))

    def test_provider_log_is_scoped_to_completed_rows(self):
        def access(request, status):
            return f'INFO:     172.18.0.4:30123 - "{request} HTTP/1.1" {status}\n'
        search = access("POST /api/v1/search", "200 OK")
        begin = access("GET /brain-real/BR-30/begin", "404 Not Found")
        end = access("GET /brain-real/BR-30/end", "404 Not Found")
        observe = validator["observe"]
        other = access("GET /api/v1/datasets", "401 Unauthorized")
        self.assertEqual(observe([other, begin, search, end, other]), {"BR-30": [("POST", "/search", 200, None)]})
        for invalid in ([begin, search], [begin, begin, end], [begin, end, begin, end],
                        [search, begin, search, end], [begin, search, end, search]):
            with self.assertRaises(ValueError):
                observe(invalid)

    def test_search_between_marker_windows_rejects_the_run(self):
        # Astra F-02: a search after bootstrap/end and before BR-01/begin (or between two rows)
        # warms Cognee outside every plan, so the whole trace is invalid, whatever its status.
        def access(request, status):
            return f'INFO:     172.18.0.4:30123 - "{request} HTTP/1.1" {status}\n'
        marks = {name: access(f"GET /brain-real/{name}", "404 Not Found") for name in (
            "bootstrap/begin", "bootstrap/end", "BR-01/begin", "BR-01/end", "BR-03/begin", "BR-03/end")}
        window = access("POST /api/v1/search", "200 OK")
        trace = [marks["bootstrap/begin"], window, marks["bootstrap/end"], marks["BR-01/begin"], window,
                 marks["BR-01/end"], marks["BR-03/begin"], window, marks["BR-03/end"]]
        observe = validator["observe"]
        self.assertEqual(set(observe(trace)), {"bootstrap", "BR-01", "BR-03"})
        for status in ("200 OK", "403 Forbidden", "401 Unauthorized"):
            for gap in (3, 6):
                for request in ("POST /api/v1/search", "POST /api/v1/search/"):
                    with self.subTest(status=status, gap=gap, request=request), self.assertRaises(ValueError):
                        observe(trace[:gap] + [access(request, status)] + trace[gap:])

    def test_control_rejects_missing_or_extra_live_searches(self):
        records = requests("BR-30")
        for extra in (-1, 1):
            index = tokens_of(TRACE["BR-30"]).index("ok")
            modified = records[:index] + [records[index]] * (1 + extra) + records[index + 1:]
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                validator["corroborate"]("BR-30", {}, observations("BR-30", modified)["BR-30"], False, 1000)

    def test_gunicorn_log_projects_only_allowlisted_fields(self):
        def access(request, status):
            return f'172.18.0.4 - - [21/Nov/2026:08:14:10 +0000] "{request} HTTP/1.1" {status} 120 "-" "node"'
        logs = [access("GET /brain-real/BR-26/begin", 404),
                access("GET /api/v1/visualize?dataset_id=12345678-1234-4321-8765-123456789abc", 403),
                access("GET /brain-real/BR-26/end", 404)]
        self.assertEqual(validator["observe"](logs), {"BR-26": [("GET", "/visualize/#1", 403, None)]})

    def test_acknowledgements_use_readonly_host_mount(self):
        driver = Path(__file__).with_name("run-real.sh").read_text()
        for name in ("paused", "resumed"):
            self.assertIn(f'touch "$scratch/acks/{name}"', driver)
        self.assertIn('source=$scratch/acks,target=/acks,readonly', driver)

    def test_br32_records_owner_condition(self):
        reason = "owner_p1c_missing_independent_pre_ranking_partition_evidence"
        self.assertIn(reason, MATRIX["blockedCodes"])
        entry = self.entries[32]
        entry.update(status="BLOCKED", actual=reason)
        fields = {key: entry[key] for key in ("id", "input", "expected", "actual", "status")}
        entry["artifactDigest"] = hashlib.sha256(canonical(fields).encode()).hexdigest()
        self.write_receipts()
        self.verify()
        with self.assertRaises(ValueError):
            validator["validate_details"]("BR-32", {"searchCalls": 0})

    def test_f13_legacy_validator_rejects_v2_only_blocked_codes(self):
        reason = "owner_positive_missing"
        self.assertIn(reason, MATRIX["blockedCodes"])
        self.assertNotIn(reason, MATRIX["legacyBlockedCodes"])
        entry = self.entries[14]
        entry.update(status="BLOCKED", actual=reason)
        fields = {key: entry[key] for key in ("id", "input", "expected", "actual", "status")}
        entry["artifactDigest"] = hashlib.sha256(canonical(fields).encode()).hexdigest()
        self.write_receipts()
        with self.assertRaises(ValueError):
            self.verify()

    def test_symlink_is_rejected(self):
        self.receipts.symlink_to(self.tap)
        with self.assertRaises(OSError):
            self.verify()


if __name__ == "__main__":
    unittest.main()
