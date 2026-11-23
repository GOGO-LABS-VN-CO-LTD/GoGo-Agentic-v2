"""Validate and export only the protected brain-real receipt schema."""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

MATRIX = json.loads(Path(__file__).with_name("brain-real-matrix.json").read_text())
IDS = {f"BR-{index:02d}": plan for index, plan in enumerate(MATRIX["plans"], 1)}
LANE_C = {"BR-21", "BR-22"}
PG_IMAGE = "pgvector/pgvector:0.8.1-pg17@sha256:3e8b3adfd27b5707128f60956f62a793c3c9326ea8cfaf0eab7adccb5d700b21"
PARTITIONS = ["gogo-product", "product-b", "company", "personal"]
MODES = ["CHUNKS", "CHUNKS_LEXICAL"]
RESULTS = {"ok", "denied", "stale", "unverified", "unavailable", "unsupported", "timeout", "cancelled"}
METADATA = {"runId", "candidateSha", "fixtureManifestDigest", "harnessDigest", "matrixDigest", "versions", "timestamp"}


def require(condition):
    if not condition:
        raise ValueError("invalid evidence")


def shape(value, keys):
    require(type(value) is dict and value.keys() == set(keys.split()))


def matches(value, pattern):
    require(type(value) is str and re.fullmatch(pattern, value) is not None)


def digest(value):
    matches(value, r"[a-f0-9]{64}")


def count(value, maximum=600_000):
    require(type(value) is int and 0 <= value <= maximum)


def choices(values, allowed):
    require(type(values) is list and len(values) <= 8)
    require(all(type(value) is str and value in allowed for value in values))


def json_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def reject_constant(_):
    raise ValueError("invalid JSON constant")


def decode(line):
    return json.loads(line, object_pairs_hook=json_object, parse_constant=reject_constant)


def read_artifact(directory, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit)
        payload = stream.read(limit + 1)
        require(len(payload) == info.st_size)
        return payload.decode("utf-8")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def validate_details(row, details):
    # Only these result fields may contain suite data. All strings have a
    # fixed vocabulary, a known literal, or a constrained digest format.
    fields = {
        "BR-01": "searchCalls", "BR-03": "providerStatus", "BR-04": "outcome",
        "BR-05": "outcome", "BR-06": "protectedReads outcome before after verified verifiedDigest omitted reasons",
        "BR-08": "anonymous routeWithoutAttestation", "BR-09": "deadlinesMs outcomes",
        "BR-11": "modes elapsedMs verifiedDigest", "BR-12": "transitions outcomes",
        "BR-13": "firstSearchMs firstStatus", "BR-14": "modes", "BR-17": "modes",
        "BR-19": "generations anonymous staleAttestation ingestElapsedMs", "BR-23": "modes verifiedDigest",
        "BR-25": "partitions modes", "BR-26": "target principal checks",
        "BR-27": "outcomes searchCalls deniedProviderCalls harness",
        "BR-29": "invalidCallsSent originalCallsSent originalOutcome",
        "BR-30": "searchCalls verified", "BR-31": "invalidCallsSent searchCalls anonymous outcome",
        "BR-33": "searchCalls outcome verified",
    }
    require(row in fields)
    shape(details, fields[row])
    for key, value in details.items():
        if key in {"before", "after", "verifiedDigest"}:
            digest(value)
        elif key in {"outcome", "originalOutcome"}:
            choices([value], RESULTS)
        elif key in {"reasons", "outcomes"}:
            choices(value, RESULTS)
        elif key == "modes":
            require(value == MODES)
        elif key == "deadlinesMs":
            require(type(value) is list and len(value) == 2)
            for deadline in value:
                count(deadline, 5000)
        elif key == "generations":
            require(type(value) is list and len(value) == 3)
            for generation in value:
                count(generation, 3)
        elif key in {"routeWithoutAttestation", "staleAttestation"}:
            require(value == "closed")
        elif key == "transitions":
            require(value == ["revoke", "tombstone", "expire"])
        elif key == "harness":
            require(value == "mock_activity_environment")
        elif key == "target":
            require(value == "personal")
        elif key == "principal":
            require(value == "company")
        elif key == "checks":
            require(value == ["search", "list", "export", "visualize"])
        else:
            count(value, 1_800_000 if key == "ingestElapsedMs" else 600_000)

    exact = {
        "BR-01": {"searchCalls": 0}, "BR-04": {"outcome": "stale"},
        "BR-27": {"outcomes": ["ok", "denied", "denied", "denied", "ok", "denied", "ok"], "searchCalls": 3,
                  "deniedProviderCalls": 0, "harness": "mock_activity_environment"},
        "BR-06": {"protectedReads": 0, "outcome": "unverified", "verified": 1, "omitted": 2},
        "BR-08": {"anonymous": 401}, "BR-09": {"outcomes": ["timeout", "cancelled"]},
        "BR-19": {"generations": [1, 2, 3], "anonymous": 401}, "BR-25": {"partitions": 4},
        "BR-29": {"invalidCallsSent": 0, "originalCallsSent": 1, "originalOutcome": "unverified"},
        "BR-30": {"searchCalls": 2, "verified": 2},
        "BR-31": {"invalidCallsSent": 0, "searchCalls": 2, "anonymous": 401, "outcome": "unavailable"},
        "BR-33": {"searchCalls": 1, "verified": 2, "outcome": "denied"},
    }
    require(all(details[key] == value for key, value in exact.get(row, {}).items()))
    if row == "BR-03":
        require(details["providerStatus"] in (403, 404))
    elif row == "BR-05":
        require(details["outcome"] in ("denied", "stale"))
    elif row == "BR-06":
        require(details["before"] == details["after"] and sorted(details["reasons"]) == ["denied", "unverified"])
    elif row == "BR-09":
        short, normal = details["deadlinesMs"]
        require(20 <= normal <= 5000 and short == min(200, normal))
    elif row == "BR-12":
        outcomes = details["outcomes"]
        require(len(outcomes) == 3 and outcomes[0] == "denied" and all(x in ("denied", "stale") for x in outcomes))
    elif row == "BR-13":
        require(details["firstStatus"] in (403, 404) and details["firstSearchMs"] > 0)
    elif row == "BR-11":
        require(details["elapsedMs"] > 0)
    elif row == "BR-19":
        require(details["ingestElapsedMs"] > 0)


# Only accept provider access records. Never persist raw URLs, log lines or bodies.
REQUEST = r'"(GET|POST|DELETE) ([^ "\s]+) HTTP/[\d.]+" (\d{3})'
UVICORN = re.compile(r'\s*(?:INFO:\s+)?[\d.a-fA-F:]+:\d+ - ' + REQUEST + r'(?: [A-Za-z ]+)?\s*')
GUNICORN = re.compile(r'[\d.a-fA-F:]+ - - \[[^\]]+\] ' + REQUEST + r' (?:\d+|-) "[^"]*" "[^"]*"\s*')
# The host collects the log with `docker logs --timestamps`: the daemon prefixes each line with
# the time it received it (RFC 3339, nanoseconds). Those times are control-observed.
STAMP = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z (.*)", re.DOTALL)


def stamp_ms(seconds, fraction):
    whole = datetime.strptime(seconds, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    return whole * 1000 + int((fraction or "0").ljust(9, "0")) / 1_000_000


# Project only known routes. Row-local ordinals bind repeated UUIDs without
# writing identifiers, query strings, or other candidate-controlled text to TAP.
UUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
PERMISSIONS = ("delete", "read", "share", "write")
PERMISSION_QUERIES = {"permission_name=" + name for name in PERMISSIONS}
STATIC_ROUTES = {"/datasets", "/add", "/cognify", "/delete", "/auth/login", "/auth/register", "/search"}


def observed_event(method, target, status, ids):
    if not target.startswith("/api/v1/"):
        return None
    path, _, query = target[len("/api/v1"):].partition("?")
    path = path.rstrip("/")
    route = path if path in STATIC_ROUTES else None
    detail = re.fullmatch(rf"/datasets/({UUID})(/data|/graph)?", path)
    principal = re.fullmatch(rf"/permissions/(datasets|principals)/({UUID})(/datasets)?", path)
    if detail:
        dataset, suffix = detail.groups()
        number = ids.setdefault(dataset.lower(), len(ids) + 1)
        route = f"/datasets/#{number}" + (suffix or "")
    elif principal:
        kind, reader, suffix = principal.groups()
        number = ids.setdefault(reader.lower(), len(ids) + 1)
        if kind == "datasets" and not suffix and query == "permission_name=read":
            route = f"/permissions/datasets/#{number}"
        elif kind == "principals" and suffix and query in PERMISSION_QUERIES:
            route = f"/permissions/principals/#{number}/datasets?" + query
    elif path == "/visualize" or re.fullmatch(r"/(?:[^/]+/)*export(?:/[^/]+)*", path):
        # datasetReadRoute supplies exactly one UUID in a path or query parameter.
        targets = [segment for segment in path.split("/") if re.fullmatch(UUID, segment)]
        parameter = re.fullmatch(rf"(?:id|dataset_?id)=({UUID})", query, re.IGNORECASE)
        if parameter:
            targets.append(parameter[1])
        if len(targets) == 1:
            number = ids.setdefault(targets[0].lower(), len(ids) + 1)
            family = "/visualize" if path == "/visualize" else "/export"
            route = f"{family}/#{number}"
    return (method, route, int(status)) if route else None


def observe(lines):
    rows = {}
    active = None
    last = 0
    for line in lines:
        line = line.rstrip("\n")
        stamped = STAMP.fullmatch(line)
        at = stamp_ms(stamped[1], stamped[2]) if stamped else None
        text = stamped[3] if stamped else line
        record = UVICORN.fullmatch(text) or GUNICORN.fullmatch(text)
        if not record:
            continue
        method, path, status = record.groups()
        rewarm = re.fullmatch(r"/brain-real/(BR-\d{2}|bootstrap)/rewarm", path)
        marker = re.fullmatch(r"/brain-real/(BR-\d{2}|bootstrap)/(begin|end)", path)
        if rewarm and method == "GET":
            # A re-warm marker belongs to the open window of the same row, never outside one.
            require(active is not None and rewarm[1] == active)
            rows[active].append((REWARM_MARK[0], REWARM_MARK[1], int(status), at))
        elif marker and method == "GET":
            row, phase = marker.groups()
            require(row in IDS or row == "bootstrap")
            if phase == "begin":
                if row == "bootstrap":
                    # The shared bootstrap is bracketed too, once, before any row.
                    require(active is None and last == 0 and row not in rows)
                else:
                    require(active is None and int(row[3:]) > last)
                    last = int(row[3:])
                active = row
                rows[row] = []
                ids = {}
            else:
                require(row == active)
                active = None
        elif active:
            event = observed_event(method, path, status, ids)
            if event:
                rows[active].append((*event, at))
        else:
            # A search outside the bootstrap and row windows (before bootstrap, between
            # bootstrap/end and the first row, between rows, after the last) could warm a cache
            # unseen by any plan, so it invalidates the whole run.
            require(not (method == "POST" and path.partition("?")[0].rstrip("/") == "/api/v1/search"))
    require(active is None)
    return rows


# Ordered provider calls made inside each matrix row's markers. Shared setup
# outside the markers cannot satisfy a row. Each step consumes exactly one log entry.
def search(*statuses):
    return ("POST", "/search", statuses)


OK = search(200)
DENIED = search(403, 404)
POSTURE = [search(401), DENIED, OK]
REGISTERED = POSTURE + [OK]  # lexical registration control
CREATE = ("POST", "/datasets", (200, 201))
INGEST = [("POST", "/add", (200, 201)), ("POST", "/cognify", (200,))]
FIXTURE = [CREATE, *INGEST]
MEMORY_READ = FIXTURE + REGISTERED + [OK]
CITATIONS = REGISTERED + [OK] * 4
LIST = ("GET", "/datasets", (200,))
GRANT = ("POST", "/permissions/datasets/#1", (200,))
REVOKE = ("DELETE", "/permissions/datasets/#1", (200,))
GRANTS = [("GET", "/permissions/principals/#1/datasets?permission_name=" + name, (200,)) for name in PERMISSIONS]
TWO_TARGETS = [CREATE, CREATE, *INGEST, *INGEST, GRANT, *REGISTERED, *REGISTERED]
USER = [("POST", "/auth/register", (201,)), ("POST", "/auth/login", (200,))]
# Part 2b wired Activity turn. Activation probes (posture + lexical registration control) are
# controls of the harness route factory, not gateway-authorized searches; then one gateway search.
# A denied turn makes no provider call.
TURN = REGISTERED + [OK]


# BLK-BR-SEARCH (Owner 2026-11-21): every successful cognify is followed immediately by one
# warm-up search with the dataset owner's credential (admin 5 s bound). It is not a measured
# search; its real duration is recorded (run_start bootstrapWarmupMs, row details warmupMs).
WARMUP = search(200)
WARMUP_MAX_MS = 6_000  # 5 s client bound plus rounding up of the measured duration
# A warm-up's control-observed duration runs from the cognify response line to the warm-up
# response line. The candidate's own measurement must agree within this tolerance.
WARMUP_TOLERANCE_MS = 250


# Owner 2026-11-21 (option A, after LRU eviction made reopened datasets search in ~1.5 s): each
# counted search is immediately preceded by one re-warm: a GET /brain-real/<row>/rewarm marker,
# then one search 200 with the dataset owner's credential on the same dataset. It is excluded from
# the verdict and its real duration is recorded (run_start bootstrapRewarmMs, row rewarmMs).
# The control sees the re-warm's position, status and timing; the access log carries no body or
# principal, so "same dataset, owner credential" is the candidate's claim (F-01).
REWARM_MARK = ("GET", "rewarm", (404,))
REWARM = search(200)
# The retry and optional post-delete read follow a search on the same dataset. Both are timed.
UNWARMED = (*OK, "counted")
# A paused call can finish server-side after cancellation, outside its client deadline.
PAUSED_REPLY = (*OK, "paused")


def rewarmed(plan):
    result = []
    for step in plan:
        if len(step) == 4:
            result.append(step)
        elif step[:2] == ("POST", "/search"):
            result.extend([REWARM_MARK, REWARM, (*step, "counted")])
        else:
            result.append(step)
    return result


def observed_rewarms(events):
    # Call only on a trace that matched a re-warmed plan: every marker is followed by its re-warm.
    timings = []
    for index, event in enumerate(events):
        if event[:2] == REWARM_MARK[:2]:
            following = events[index + 1]
            require(following[:3] == ("POST", "/search", 200) and event[3] is not None and following[3] is not None)
            timings.append(following[3] - event[3])
    return timings


def check_rewarms(claimed, events):
    observed = observed_rewarms(events)
    require(type(claimed) is list and len(claimed) == len(observed))
    for value, seen in zip(claimed, observed):
        count(value, WARMUP_MAX_MS)
        require(seen >= 0 and abs(value - seen) <= WARMUP_TOLERANCE_MS)


def prepared(plan):
    return warmed(rewarmed(plan))


def warmed(plan):
    result = []
    for step in plan:
        result.append(step)
        if step[:2] == ("POST", "/cognify"):
            result.append(WARMUP)
    return result


def warmup_durations(values, maximum=16):
    require(type(values) is list and len(values) <= maximum)
    for value in values:
        count(value, WARMUP_MAX_MS)


def observed_warmups(events):
    # Call only on a trace that matched a warmed plan: every cognify is followed by its warm-up.
    timings = []
    for index, event in enumerate(events):
        if event[:2] == ("POST", "/cognify"):
            following = events[index + 1]
            require(following[:3] == ("POST", "/search", 200) and event[3] is not None and following[3] is not None)
            timings.append(following[3] - event[3])
    return timings


def check_warmups(claimed, events):
    observed = observed_warmups(events)
    require(len(claimed) == len(observed))
    for value, seen in zip(claimed, observed):
        require(seen >= 0 and abs(value - seen) <= WARMUP_TOLERANCE_MS)


def trace_matches(plan, events, search_ms):
    if len(plan) != len(events):
        return False
    previous_at = None
    for step, (method, route, status, at) in zip(plan, events):
        if step[:2] != (method, route) or status not in step[2]:
            return False
        if step[3:] == ("counted",):
            # The previous response precedes dispatch (re-warm, or the prior search for
            # an unwarmed retry/read). The gap bounds the counted request conservatively.
            if previous_at is None or at is None or not 0 <= at - previous_at <= search_ms:
                return False
        previous_at = at
    return True


# Outsider reads on the real per-dataset routes of Cognee 1.6.10 (GET /datasets/{id} does not
# exist there). The owner's /data read shows the route exists, so the outsider's 403/404 is a denial.
def outsider_reads(n):
    return [("GET", f"/datasets/#{n}/data", (200,)), ("GET", f"/datasets/#{n}/data", (403, 404)),
            ("GET", f"/datasets/#{n}/graph", (403, 404))]


OUTSIDER = [LIST] + [step for n in range(1, 5) for step in (DENIED, DENIED, *outsider_reads(n))]
# Shared bootstrap, bracketed by /brain-real/bootstrap markers: anonymous list, outsider account,
# four partitions (account, dataset, ingest + warm-up), posture on the first, outsider control.
BOOTSTRAP = ([("GET", "/datasets", (401,))] + USER + (USER + FIXTURE) * len(PARTITIONS)
             + POSTURE + OUTSIDER)


def required_sequences(row, details):
    if row == "BR-03":
        return [POSTURE + [search(details["providerStatus"])]]
    if row == "BR-13":
        return [[GRANT, OK, REVOKE, search(details["firstStatus"]), OK]]
    if row == "BR-09":
        # Paused calls are not re-warmed (they never reach Cognee before their deadline); up to two
        # may finish server-side after unpause. The positive search after resume is re-warmed.
        return [POSTURE + [PAUSED_REPLY] * n + [OK] for n in (0, 1, 2)]
    if row == "BR-11":
        # The catalog fallback is optional. Per mode: absent and positive searches, then a gateway
        # read that may or may not reach the provider (not re-warmed: same dataset, just searched).
        return [
            FIXTURE + REGISTERED + [OK] + catalog + [(method, "/delete", (200, 204))]
            + [OK, OK] + [UNWARMED] * first + [OK, OK] + [UNWARMED] * second + FIXTURE * 2 + CITATIONS
            for catalog in ([], [("GET", "/datasets/#1/data", (200,))])
            for method in ("DELETE", "POST") for first in (0, 1) for second in (0, 1)
        ]
    plans = {
        "BR-01": POSTURE,
        "BR-04": REGISTERED + [OK] + FIXTURE + REGISTERED + [OK],
        "BR-05": MEMORY_READ + [OK],
        "BR-06": POSTURE + [OK] + FIXTURE + REGISTERED + [OK],
        "BR-08": POSTURE,
        "BR-12": MEMORY_READ + (MEMORY_READ + [OK]) * 2,
        "BR-14": [OK, OK],
        "BR-17": [OK] * 6,
        "BR-19": POSTURE * 2 + [("POST", "/auth/register", (201,)), ("POST", "/auth/login", (200,)), GRANT]
                 + POSTURE + [REVOKE],
        "BR-23": CITATIONS * 2,
        "BR-25": OUTSIDER,
        "BR-26": [DENIED, DENIED, LIST, ("GET", "/export/#1", (200,)), ("GET", "/export/#1", (403, 404)),
                  ("GET", "/visualize/#1", (200,)), ("GET", "/visualize/#1", (403, 404))],
        "BR-27": USER + FIXTURE + [GRANT] + TURN * 3 + [REVOKE],
        "BR-29": POSTURE + [OK],
        "BR-30": TWO_TARGETS + GRANTS + [OK, OK] + GRANTS + [REVOKE],
        # The retry's second attempt follows the re-warmed first one on the same dataset.
        "BR-31": POSTURE + [("POST", "/auth/login", (400, 401)), GRANT, OK, OK, UNWARMED, REVOKE],
        "BR-33": TWO_TARGETS + [OK, OK, DENIED, OK, ("POST", "/permissions/datasets/#2", (200,)), OK,
                                ("DELETE", "/permissions/datasets/#2", (200,)), DENIED, OK, REVOKE],
    }
    return [plans[row]]


def corroborate(row, details, events, paused, search_ms):
    require(row != "BR-09" or paused)
    if row == "BR-30":
        # Each four-permission snapshot runs concurrently via Promise.all.
        # Sort only within its fixed window, preserving both search boundaries.
        events = list(events)
        plan = prepared(required_sequences(row, details)[0])
        windows = [index for index, step in enumerate(plan) if step[1].startswith("/permissions/principals/")]
        require(len(windows) == 2 * len(GRANTS))
        for offset in (windows[0], windows[len(GRANTS)]):
            require(windows[windows.index(offset) + len(GRANTS) - 1] == offset + len(GRANTS) - 1)
            events[offset:offset + len(GRANTS)] = sorted(events[offset:offset + len(GRANTS)])
    for plan in map(prepared, required_sequences(row, details)):
        if trace_matches(plan, events, search_ms):
            return
    raise ValueError("invalid evidence")


def input_digests(control_root, candidate_harness, authorized_harness=None):
    manifest = (control_root / "test/fixtures/brain-synthetic/manifest.json").read_bytes()
    harness = candidate_harness.read_bytes()
    harness_digest = hashlib.sha256(harness).hexdigest()
    if authorized_harness is not None:
        digest(authorized_harness)
        require(harness_digest == authorized_harness)
    return {"fixtureManifestDigest": hashlib.sha256(manifest).hexdigest(),
            "harnessDigest": harness_digest}, len(decode(manifest)["documents"])


def validate(directory, evidence, run, candidate, image, openapi, budget, successful, inputs, observations, paused, search_ms):
    lines = read_artifact(directory, "receipts.jsonl", 256 * 1024).splitlines()
    require(len(lines) == len(IDS) + 1)
    start, *rows = map(decode, lines)
    require(type(start) is dict and start.keys() == METADATA | {"event", "input"})
    require(start["event"] == "run_start")
    shape(start["input"], "partitions fixtureCount bootstrapWarmupMs bootstrapRewarmMs")
    # One warm-up per bootstrap partition; fewer only when bootstrap failed (then no row can pass).
    warmup_durations(start["input"]["bootstrapWarmupMs"], len(PARTITIONS))
    warmup_durations(start["input"]["bootstrapRewarmMs"], 64)
    require(start["input"]["partitions"] == PARTITIONS)
    count(start["input"]["fixtureCount"], 256)
    pins, fixture_count = inputs
    require(start["input"]["fixtureCount"] == fixture_count)
    digest(start["fixtureManifestDigest"])
    digest(start["harnessDigest"])
    identity = {
        "runId": run, "candidateSha": candidate, "matrixDigest": MATRIX["matrixDigest"],
        **pins,
    }
    versions = start["versions"]
    shape(versions, "cognee api adapter port imageDigest openApiDigest postgresImage node")
    require(versions == {"cognee": "1.6.10", "api": "1.0.0", "adapter": 1, "port": 1,
                         "imageDigest": image, "openApiDigest": openapi, "postgresImage": PG_IMAGE,
                         "node": versions["node"]})
    require(type(versions["adapter"]) is int and type(versions["port"]) is int)
    matches(versions["node"], r"v[0-9]{1,2}\.[0-9]{1,3}\.[0-9]{1,3}")
    identity["versions"] = versions
    for entry in [start, *rows]:
        require(type(entry) is dict and all(entry.get(key) == value for key, value in identity.items()))
        require(canonical(entry["versions"]) == canonical(versions))
        matches(entry.get("timestamp"), r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")

    tap = evidence.joinpath("tap.log").read_text()
    tap_rows = re.findall(r"^\s+(ok|not ok) \d+ - (BR-\d{2})$", tap, re.MULTILINE)
    tap_status = {row: tag for tag, row in tap_rows}
    require(len(tap_rows) == len(IDS) and tap_status.keys() == IDS.keys())
    seen = set()
    for entry in rows:
        require(entry.keys() == METADATA | {"id", "input", "scope", "expected", "actual", "status", "artifactDigest"})
        row, status = entry["id"], entry["status"]
        require(row in IDS and row not in seen and entry["scope"] == "synthetic-lane-b")
        seen.add(row)
        require(entry["expected"] == IDS[row])
        require(entry["input"] == {"fixtureManifestDigest": identity["fixtureManifestDigest"], "scenario": IDS[row]})
        actual = entry["actual"]
        if row in LANE_C:
            require(status == "LANE_C" and actual == "outside_lane_b")
        elif status == "PASS":
            require(row in observations and type(actual) is dict and "warmupMs" in actual and "rewarmMs" in actual)
            warmups, rewarms = actual["warmupMs"], actual["rewarmMs"]
            warmup_durations(warmups)
            warmup_durations(rewarms, 128)
            actual = {key: value for key, value in actual.items() if key not in ("warmupMs", "rewarmMs")}
            validate_details(row, actual)
            corroborate(row, actual, observations[row], paused, search_ms)
            # One warm-up per cognify in this row, each agreeing with the control-observed timing.
            check_warmups(warmups, observations[row])
            # One re-warm per re-warmed counted search, each agreeing with the control timing.
            check_rewarms(rewarms, observations[row])
            if row == "BR-09":
                require(actual["deadlinesMs"] == [min(200, search_ms), search_ms])
            if row == "BR-11":
                require(actual["elapsedMs"] <= budget)
        else:
            # This module validates only the legacy six-file contract. Candidate v2 codes are not
            # accepted merely because the shared matrix also describes the dormant v2 lane.
            codes = {"BLOCKED": MATRIX["legacyBlockedCodes"], "FAIL": MATRIX["legacyFailureCodes"]}
            require(not successful and status in codes and actual in codes[status])
        require(tap_status[row] == ("ok" if status in {"PASS", "LANE_C"} else "not ok"))
        record = {key: entry[key] for key in ("id", "input", "expected", "actual", "status")}
        require(entry["artifactDigest"] == hashlib.sha256(canonical(record).encode()).hexdigest())
    require(seen == IDS.keys())
    if any(entry["status"] == "PASS" for entry in rows):
        # A passing row needs the whole bootstrap trace: exactly one warm-up per partition and no
        # other search, with each recorded duration matching the control-observed timing.
        require("bootstrap" in observations and trace_matches(prepared(BOOTSTRAP), observations["bootstrap"], search_ms))
        require(len(start["input"]["bootstrapWarmupMs"]) == len(PARTITIONS))
        check_warmups(start["input"]["bootstrapWarmupMs"], observations["bootstrap"])
        check_rewarms(start["input"]["bootstrapRewarmMs"], observations["bootstrap"])
    require(successful == all(entry["status"] in {"PASS", "LANE_C"} for entry in rows))

    measured = next((entry["actual"]["elapsedMs"] for entry in rows
                     if entry["id"] == "BR-11" and entry["status"] == "PASS"), None)
    rebuild = None
    try:
        rebuild = decode(read_artifact(directory, "rebuild-time.json", 2048))
        require(type(rebuild) is dict)
    except FileNotFoundError:
        require(not successful and measured is None)
    if rebuild is not None:
        shape(rebuild, "runId fixtureManifestDigest elapsedMs budgetMs status")
        require(rebuild["runId"] == run and rebuild["fixtureManifestDigest"] == identity["fixtureManifestDigest"])
        count(rebuild["elapsedMs"])
        count(rebuild["budgetMs"])
        require(measured is None or measured == rebuild["elapsedMs"])
        within = rebuild["elapsedMs"] <= budget
        require(rebuild["budgetMs"] == budget and rebuild["status"] == ("measured" if within else "over_budget"))
        require(not successful or within)

    # Serialize validated objects anew. Do not copy candidate-owned files.
    with evidence.joinpath("tap.log").open("a") as output:
        output.write("# control-http-status " + canonical(observations) + "\n")
        for entry in [start, *rows]:
            output.write("# receipt " + canonical(entry) + "\n")
    if rebuild is not None:
        evidence.joinpath("rebuild-time.json").write_text(canonical(rebuild) + "\n")


def legacy_selected(policy_path):
    """This validator reads the legacy six-file contract only. Trusted policy selects the contract."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("cops", Path(__file__).with_name("cops.py"))
    cops = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cops)
    try:
        return cops.select_contract(policy_path) == "legacy"
    except cops.Refused:
        return False


if __name__ == "__main__":
    runtime_dir, destination, run_id, sha, image_digest, openapi_digest, rebuild_budget, result, acks, harness = sys.argv[1:]
    if not legacy_selected(Path(__file__).with_name("contract-policy.json")):
        raise SystemExit("brain-real receipt validation failed: legacy contract not selected")
    try:
        directory_fd = os.open(runtime_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            validate(directory_fd, Path(destination), run_id, sha, image_digest, openapi_digest,
                     int(rebuild_budget), int(result) == 0, input_digests(Path(__file__).resolve().parents[2], Path(harness),
                                                                         os.environ["BRAIN_REAL_HARNESS_DIGEST"]),
                     observe(sys.stdin), all((Path(acks) / name).is_file() for name in ("paused", "resumed")),
                     int(os.environ["BRAIN_REAL_SEARCH_MS"]))
        finally:
            os.close(directory_fd)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise SystemExit("brain-real receipt validation failed") from None
