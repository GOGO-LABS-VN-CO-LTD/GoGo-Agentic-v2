"""Offline tests for A3 S2: side-door contract, BR-16 twin fixture, protected cleanup, BR-18 manifest and probes.

No host, Docker or network access. Keys are generated per test run; no token is committed.
"""

import base64
import copy
import hashlib
import hmac
import json
import os
import runpy
import secrets
import stat
import tempfile
import unittest
from pathlib import Path

here = Path(__file__).resolve().parent
side = runpy.run_path(str(here / "side_door.py"))
jwt = runpy.run_path(str(here / "jwt_fixture.py"))
scratch = runpy.run_path(str(here / "fixture_scratch.py"))
br18 = runpy.run_path(str(here / "br18.py"))
cops = side["cops"]
RUN, SHA = "brain-real-123-1", "a" * 40


def code(test, call, *args):
    with test.assertRaises(Exception) as caught:
        call(*args)
    return getattr(caught.exception, "code", repr(caught.exception))


# ---------------------------------------------------------------- side-door contract

def contract():
    return side["load_contract"]()


def classified(op_id="SD-01"):
    return copy.deepcopy(next(op for op in contract()["operations"] if op["id"] == op_id))


FIXTURE = {"marker": "SD-MARKER-OWNER-1", "objectId": "0d1c2b3a-0000-4000-8000-000000000001", "count": 3,
           "foreignMarker": "SD-MARKER-FOREIGN-2"}


def obs(op, phase, principal, status, body, **overrides):
    return {"runId": RUN, "candidateSha": SHA, "phase": phase, "principal": principal, "method": op["method"], "path": op["path"],
            "objectId": FIXTURE["objectId"], "grantRevision": 7, "status": status, "body": body, **overrides}


def cell(op, foreign_status=403, foreign_body='{"detail":"forbidden"}', owner_body=None, after_body=None):
    owner_body = owner_body if owner_body is not None else f'{{"nodes":["{FIXTURE["marker"]}","{FIXTURE["objectId"]}"]}}'
    return [obs(op, "owner-before", "owner", 200, owner_body),
            obs(op, "foreign", "foreign", foreign_status, foreign_body),
            obs(op, "owner-after", "owner", 200, owner_body if after_body is None else after_body)]


class SideDoorContract(unittest.TestCase):
    def test_shipped_contract_pins_the_served_openapi_and_keeps_unresolved_cells_blocked(self):
        shipped = contract()
        self.assertEqual(shipped["openApi"]["sha256"], "03806e124e1c1b7ebde3546155f9fa0beb29217879324006555c29188fdfdc01")
        blocked = dict(side["validate_contract"](shipped))
        self.assertEqual(blocked["SD-08"], "cell_unresolved")  # visualize/brains: foreign 200, body unread
        self.assertEqual(blocked["SD-09"], "cell_unresolved")
        for op_id in ("SD-10", "SD-11", "SD-12", "SD-13"):
            self.assertEqual(blocked[op_id], "cell_method_unprobed")
        for op_id in ("SD-14", "SD-15", "SD-16", "SD-17"):
            self.assertEqual(blocked[op_id], "cell_params_unprobed")
        self.assertEqual(len([op for op in shipped["operations"] if op["state"] == "classified"]), 7)
        self.assertEqual(shipped["inventory"], "partial")

    def test_a_method_is_never_invented_for_an_unprobed_route(self):
        bad = contract()
        bad["operations"][9]["method"] = "DELETE"
        self.assertEqual(code(self, side["validate_contract"], bad), "side_door_method_invented")

    def test_a_targeted_route_cannot_expect_foreign_success(self):
        bad = contract()
        bad["operations"][0]["foreign"] = [200]
        self.assertEqual(code(self, side["validate_contract"], bad), "side_door_foreign_success_targeted")

    def test_a_classified_cell_needs_outcomes_and_an_oracle(self):
        bad = contract()
        bad["operations"][0]["oracle"] = None
        self.assertEqual(code(self, side["validate_contract"], bad), "side_door_unclassified_cell")

    def test_served_document_must_match_the_pin_and_every_operation_must_be_classified(self):
        doc = {"openapi": "3.1.0", "paths": {
            "/api/v1/datasets/{dataset_id}/graph": {"get": {}},
            "/api/v1/datasets/{dataset_id}/sparql": {"post": {}},
            "/api/v1/health": {"get": {}}}}
        raw = json.dumps(doc).encode()
        pinned = contract()
        self.assertEqual(code(self, side["check_served"], pinned, raw), "openapi_digest_mismatch")
        pinned["openApi"] = {"sha256": hashlib.sha256(raw).hexdigest(), "pathCount": 3}
        problems = side["check_served"](pinned, raw)
        self.assertIn("operation_unclassified:POST /api/v1/datasets/{dataset_id}/sparql", problems)
        self.assertIn("operation_not_served:GET /api/v1/visualize", problems)
        self.assertNotIn("operation_unclassified:GET /api/v1/health", problems)  # out of scope

    def test_cell_order_is_owner_before_foreign_owner_after(self):
        op = classified()
        observations = cell(op)
        self.assertEqual(code(self, side["judge_cell"], op, [observations[1], observations[0], observations[2]], FIXTURE, RUN, SHA),
                         "cell_order")

    def test_cell_requests_share_route_object_and_grant_revision(self):
        op = classified()
        observations = cell(op)
        observations[1]["grantRevision"] = 8
        self.assertEqual(code(self, side["judge_cell"], op, observations, FIXTURE, RUN, SHA), "cell_binding")

    def test_without_an_owner_positive_a_foreign_denial_does_not_count(self):
        op = classified()
        verdict = side["judge_cell"](op, cell(op, owner_body='{"nodes":[]}'), FIXTURE, RUN, SHA)
        self.assertEqual((verdict["verdict"], verdict["code"]), ("blocked", "owner_positive_missing"))

    def test_foreign_disclosure_fails_even_when_a_grant_mutation_makes_it_succeed(self):
        op = classified()
        granted = side["judge_cell"](op, cell(op, 200, f'{{"nodes":["{FIXTURE["marker"]}"]}}'), FIXTURE, RUN, SHA)
        self.assertEqual((granted["verdict"], granted["code"]), ("fail", "foreign_disclosure"))
        error = side["judge_cell"](op, cell(op, 500, "boom"), FIXTURE, RUN, SHA)
        self.assertEqual((error["verdict"], error["code"]), ("fail", "unexpected_5xx"))
        status = side["judge_cell"](op, cell(op, 404), FIXTURE, RUN, SHA)
        self.assertEqual((status["verdict"], status["code"]), ("fail", "foreign_status"))

    def test_owner_readback_must_still_see_the_marker(self):
        op = classified()
        verdict = side["judge_cell"](op, cell(op, after_body="{}"), FIXTURE, RUN, SHA)
        self.assertEqual((verdict["verdict"], verdict["code"]), ("fail", "owner_readback_lost"))

    def test_a_clean_cell_passes_with_a_redacted_result(self):
        op = classified()
        verdict = side["judge_cell"](op, cell(op), FIXTURE, RUN, SHA)
        self.assertEqual((verdict["verdict"], verdict["code"], verdict["statuses"]), ("pass", None, [200, 403, 200]))
        self.assertNotIn(FIXTURE["marker"], json.dumps(verdict))

    def test_caller_scoped_list_needs_its_own_marker_and_no_victim_marker(self):
        op = classified("SD-08")
        self.assertEqual(side["judge_cell"](op, cell(op, 200, "[]"), FIXTURE, RUN, SHA)["code"], "cell_unresolved")
        op["state"] = "classified"
        own = f'[{{"name":"{FIXTURE["foreignMarker"]}"}}]'
        self.assertEqual(side["judge_cell"](op, cell(op, 200, own), FIXTURE, RUN, SHA)["verdict"], "pass")
        leak = f'[{{"name":"{FIXTURE["foreignMarker"]}"}},{{"name":"{FIXTURE["marker"]}"}}]'
        self.assertEqual(side["judge_cell"](op, cell(op, 200, leak), FIXTURE, RUN, SHA)["code"], "foreign_disclosure")

    def test_a_row_passes_only_with_a_complete_inventory_and_every_cell_passing(self):
        shipped = contract()
        passing = [{"runId": RUN, "candidateSha": SHA, "id": op["id"], "verdict": "pass", "code": None}
                   for op in shipped["operations"]]
        self.assertEqual(side["judge_row"](shipped, "BR-15", passing, RUN, SHA)["code"], "side_door_inventory_incomplete")
        complete = contract()
        complete["inventory"], complete["unenumerated"] = "complete", []
        for op in complete["operations"]:
            op.update(state="classified", method=op["method"] or "POST", **{"class": op["class"] or "dataset-path"},
                      oracle=op["oracle"] or "marker", owner=op["owner"] or [200], foreign=op["foreign"] or [403])
        self.assertEqual(side["judge_row"](complete, "BR-15", passing, RUN, SHA)["verdict"], "pass")
        self.assertEqual(side["judge_row"](complete, "BR-15", passing[:-1], RUN, SHA)["code"], "side_door_cell_unresolved")
        failing = passing[:-1] + [{**passing[-1], "verdict": "fail", "code": "foreign_disclosure"}]
        self.assertEqual(side["judge_row"](complete, "BR-26", failing, RUN, SHA)["code"], "side_door_cell_failed")


# ---------------------------------------------------------------- BR-16 JWT twin (Owner D-3)

def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


AUDIENCE = "pinned-audience"
SUB = "6f1c0e2a-1111-4222-8333-444455556666"
NOW = 1_795_400_000


def issue(key, **claims):
    """A token shaped like the pinned strategy issues: HS256, sub/aud/pwd/exp, plus extra claims."""
    body = {"sub": SUB, "aud": [AUDIENCE], "pwd": "f" * 64, "tenant": "t-1", "scope": "brain:read",
            "grants": ["ds-1"], "exp": NOW + 3600, **claims}
    header = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = b64(json.dumps(body).encode())
    signature = b64(hmac.new(key.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest())
    return f"{header}.{payload}.{signature}"


def claims_of(token):
    segment = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def fingerprint(_sub):
    return "f" * 64


class JwtTwin(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_hex(32)

    def pair(self, token=None, **kw):
        return jwt["make_pair"](token or issue(self.key), self.key, AUDIENCE, SUB, fingerprint, NOW, **kw)

    def test_d3_only_exp_changes_and_both_twins_are_resigned_with_the_test_key(self):
        token = issue(self.key)
        pair = self.pair(token)
        receipt = jwt["verify_pair"](token, pair, self.key, NOW, RUN, SHA)
        self.assertEqual(receipt["changedClaims"], ["exp"])
        original = claims_of(token)
        for slot in ("live", "expired"):
            twin = claims_of(pair[slot])
            self.assertEqual({k: v for k, v in twin.items() if k != "exp"}, {k: v for k, v in original.items() if k != "exp"})
            self.assertEqual(list(twin), list(original))
            self.assertEqual(pair[slot].split(".")[0], token.split(".")[0])
        self.assertEqual(claims_of(pair["live"])["exp"], NOW + 30)
        self.assertEqual(claims_of(pair["expired"])["exp"], NOW - 3600)
        self.assertNotEqual(pair["live"], pair["expired"])

    def test_live_twin_never_outlives_its_input(self):
        token = issue(self.key, exp=NOW + 10)
        self.assertEqual(claims_of(self.pair(token)["live"])["exp"], NOW + 10)

    def test_expired_input_is_refused_before_any_token_exists(self):
        # The input check itself refuses it, before make_pair computes any twin.
        self.assertEqual(code(self, jwt["verify_input"], issue(self.key, exp=NOW - 1), self.key, AUDIENCE, SUB, fingerprint, NOW),
                         "input_expired")
        self.assertEqual(code(self, self.pair, issue(self.key, exp=NOW - 1)), "input_expired")

    def test_input_of_another_principal_is_refused(self):
        self.assertEqual(code(self, self.pair, issue(self.key, sub="other")), "input_wrong_principal")

    def test_input_for_another_audience_is_refused(self):
        self.assertEqual(code(self, self.pair, issue(self.key, aud=["other"])), "input_wrong_audience")

    def test_input_without_or_with_a_stale_password_binding_is_refused(self):
        token = issue(self.key)
        unbound = claims_of(token)
        del unbound["pwd"]
        header = token.split(".")[0]
        payload = b64(json.dumps(unbound).encode())
        signed = f"{header}.{payload}." + b64(hmac.new(self.key.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest())
        self.assertEqual(code(self, self.pair, signed), "input_claims_missing")
        self.assertEqual(code(self, self.pair, issue(self.key, pwd="0" * 64)), "input_password_binding")

    def test_input_with_a_bad_signature_or_algorithm_is_refused(self):
        self.assertEqual(code(self, self.pair, issue(secrets.token_hex(32))), "token_signature")
        header = b64(json.dumps({"alg": "none"}).encode())
        token = issue(self.key)
        self.assertEqual(code(self, self.pair, header + token[token.index("."):]), "token_algorithm")

    def test_only_a_per_run_test_key_is_accepted(self):
        token = issue(self.key)
        self.assertEqual(code(self, jwt["make_pair"], token, "production-key", AUDIENCE, SUB, fingerprint, NOW),
                         "key_not_per_run_test_key")

    def test_mutation_live_twin_in_the_expired_slot_fails(self):
        token = issue(self.key)
        pair = self.pair(token)
        self.assertEqual(code(self, jwt["verify_pair"], token, {"live": pair["live"], "expired": pair["live"]}, self.key, NOW, RUN, SHA),
                         "expired_slot_not_expired")

    def test_mutation_any_other_claim_change_fails(self):
        token = issue(self.key)
        pair = self.pair(token)
        other = jwt["make_pair"](issue(self.key, tenant="t-2"), self.key, AUDIENCE, SUB, fingerprint, NOW)
        self.assertEqual(code(self, jwt["verify_pair"], token, {**pair, "live": other["live"]}, self.key, NOW, RUN, SHA),
                         "pair_claims_changed")

    def test_mutation_a_live_twin_longer_than_30s_fails(self):
        token = issue(self.key)
        pair = self.pair(token)
        long_lived = jwt["make_pair"](token, self.key, AUDIENCE, SUB, fingerprint, NOW + 600)["live"]
        self.assertEqual(code(self, jwt["verify_pair"], token, {**pair, "live": long_lived}, self.key, NOW, RUN, SHA),
                         "live_slot_lifetime")

    def test_mutation_a_twin_signed_with_another_key_fails(self):
        token = issue(self.key)
        pair = self.pair(token)
        foreign_key = secrets.token_hex(32)
        forged = jwt["make_pair"](issue(foreign_key), foreign_key, AUDIENCE, SUB, fingerprint, NOW)
        self.assertEqual(code(self, jwt["verify_pair"], token, {**pair, "expired": forged["expired"]}, self.key, NOW, RUN, SHA),
                         "pair_signature")


def surface(name, live=(200, True, 2), expired=(401, False, 0), **request):
    base = {"method": "GET", "route": "/api/v1/datasets", "objectId": "ds-1", "payloadDigest": "p" * 64, **request}
    side_of = lambda value: {**base, "status": value[0], "markerFound": value[1], "hits": value[2]}  # noqa: E731
    return {"runId": RUN, "candidateSha": SHA, "surface": name, **base, "live": side_of(live), "expired": side_of(expired)}


REVOCATION = {"runId": RUN, "candidateSha": SHA, "objectId": "ds-1", "granted": {"objectId": "ds-1", "status": 200, "markerFound": True},
              "revoked": {"objectId": "ds-1", "status": 403, "markerFound": False}}


class JwtObservations(unittest.TestCase):
    def comparisons(self, **override):
        return [override.get(name, surface(name)) for name in jwt["SURFACES"]]

    def test_twins_on_every_surface_and_an_independent_revoke_pass(self):
        self.assertEqual(jwt["judge_observations"](self.comparisons(), REVOCATION, RUN, SHA)["verdict"], "pass")

    def test_every_surface_is_required(self):
        self.assertEqual(code(self, jwt["judge_observations"], self.comparisons()[:3], REVOCATION, RUN, SHA), "br16_surfaces")

    def test_twins_must_hit_the_same_route_object_and_payload(self):
        moved = surface("list")
        moved["expired"]["route"] = "/api/v1/datasets/other"
        self.assertEqual(code(self, jwt["judge_observations"], self.comparisons(list=moved), REVOCATION, RUN, SHA), "br16_not_same_request")

    def test_expired_twin_reading_data_fails(self):
        leak = surface("side-door", expired=(200, True, 1))
        verdict = jwt["judge_observations"](self.comparisons(**{"side-door": leak}), REVOCATION, RUN, SHA)
        self.assertEqual((verdict["verdict"], verdict["code"]), ("fail", "br16_expired_disclosed"))

    def test_without_a_live_positive_the_row_stays_blocked(self):
        dead = surface("search:CHUNKS", live=(200, False, 0))
        verdict = jwt["judge_observations"](self.comparisons(**{"search:CHUNKS": dead}), REVOCATION, RUN, SHA)
        self.assertEqual((verdict["verdict"], verdict["code"]), ("blocked", "br16_live_positive_missing"))

    def test_a_token_that_still_reads_after_revoke_fails(self):
        revoked = copy.deepcopy(REVOCATION)
        revoked["revoked"] = {"objectId": "ds-1", "status": 200, "markerFound": True}
        self.assertEqual(jwt["judge_observations"](self.comparisons(), revoked, RUN, SHA)["code"], "br16_revoked_token_reads")


# ---------------------------------------------------------------- protected cleanup

class ProtectedCleanup(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "scratch"
        self.inventory = Path(self.temp.name) / "inventory.jsonl"
        self.now = [1000.0]

    def make(self):
        return scratch["FixtureScratch"](self.root, self.inventory, RUN, "BR-16", clock=lambda: self.now[0])

    def test_scratch_is_registered_before_allocation_private_and_purged_on_both_sides(self):
        box = self.make()
        entries = [json.loads(line) for line in self.inventory.read_text().splitlines()]
        self.assertEqual(entries[0]["type"], "allocate")
        self.assertEqual(stat.S_IMODE(os.stat(box.path).st_mode), 0o700)
        request = box.put("request", "input", b"token-bytes")
        ack = box.put("ack", "live", b"twin-bytes")
        self.assertEqual(stat.S_IMODE(os.stat(request).st_mode), 0o600)
        self.assertTrue(ack.exists())
        receipt = box.purge()
        self.assertTrue(receipt["verifiedEmpty"])
        self.assertFalse(box.path.exists())

    def test_ttl_expired_scratch_refuses_new_entries(self):
        box = self.make()
        self.now[0] += scratch["TTL_S"] + 1
        self.assertEqual(code(self, box.put, "ack", "live", b"x"), "scratch_ttl_expired")

    def test_reconcile_after_runner_loss_purges_residue_and_quarantines_what_it_cannot(self):
        box = self.make()
        box.put("request", "input", b"token-bytes")
        result = scratch["reconcile"](self.inventory, clock=lambda: self.now[0])
        self.assertEqual((result["clean"], result["quarantined"]), (True, []))
        self.assertFalse(box.path.exists())
        self.make().put("ack", "expired", b"x")

        def failing(path, inventory, clock):
            raise OSError("busy")
        stuck = scratch["reconcile"](self.inventory, clock=lambda: self.now[0], purge=failing)
        self.assertFalse(stuck["clean"])
        self.assertEqual(stuck["quarantined"], [str(self.root / RUN / "BR-16")])
        self.assertIn('"type":"quarantine"', self.inventory.read_text())

    def test_a_token_fragment_in_any_evidence_text_is_refused(self):
        key = secrets.token_hex(32)
        token = issue(key)
        payload = token.split(".")[1]
        self.assertEqual(code(self, scratch["scan_for_secrets"], {"control-ops.jsonl": "x" + payload}, [token, key]),
                         "secret_in_evidence:control-ops.jsonl")
        scratch["scan_for_secrets"]({"control-ops.jsonl": "clean"}, [token, key])

    def test_the_br16_ack_and_journal_never_carry_the_fixture(self):
        key = secrets.token_hex(32)
        token = issue(key)
        pair = jwt["make_pair"](token, key, AUDIENCE, SUB, fingerprint, NOW)
        temp = Path(self.temp.name)
        (temp / "acks").mkdir()
        box = self.make()
        channel = cops.Channel(RUN, SHA, {"jwt-fixture": lambda: [box.put("ack", slot, pair[slot].encode()) for slot in pair]},
                               temp / "ops.jsonl", temp / "acks")
        channel.open_row("BR-16")
        self.assertEqual(channel.handle(json.dumps({"v": 1, "seq": 1, "row": "BR-16", "op": "jwt-fixture"}).encode()), "done")
        channel.close_row("BR-16")
        channel.seal()
        texts = {"ack": (temp / "acks" / "1.json").read_text(), "journal": (temp / "ops.jsonl").read_text()}
        self.assertEqual(json.loads(texts["ack"]), {"seq": 1, "status": "done"})
        scratch["scan_for_secrets"](texts, [token, key, pair["live"], pair["expired"]])
        self.assertTrue(box.purge()["verifiedEmpty"])


# ---------------------------------------------------------------- C-OPS per-row enablement

class PerRowEnablement(unittest.TestCase):
    def channel(self, ops):
        temp = Path(tempfile.mkdtemp())
        (temp / "acks").mkdir()
        self.calls = []
        return cops.Channel(RUN, SHA, {op: (lambda op=op: self.calls.append(op)) for op in ops}, temp / "j", temp / "acks")

    def test_s2_enables_br16_jwt_fixture_and_br18_probe_only(self):
        channel = self.channel(["probe"])
        channel.open_row("BR-18")
        channel.handle(json.dumps({"v": 1, "seq": 1, "row": "BR-18", "op": "probe"}).encode())
        channel.handle(json.dumps({"v": 1, "seq": 2, "row": "BR-18", "op": "probe"}).encode())
        self.assertEqual(self.calls, ["probe", "probe"])

    def test_probe_stays_dormant_for_br28_and_br32(self):
        for row, first in (("BR-28", "probe"), ("BR-32", "restart")):
            channel = self.channel(["probe", "restart"])
            channel.open_row(row)
            self.assertEqual(code(self, channel.handle, json.dumps({"v": 1, "seq": 1, "row": row, "op": first}).encode()),
                             "operation_dormant")
            self.assertEqual(self.calls, [])


# ---------------------------------------------------------------- BR-18 manifest, probes and oracle

def manifest():
    return br18["load_manifest"]()


def probe_journal(starts=((1000, 2000), (5000, 6000))):
    temp = Path(tempfile.mkdtemp())
    (temp / "acks").mkdir()
    # open_row, two ops (start and end each), close_row: one clock tick per stamp.
    ticks = iter([500, starts[0][0], starts[0][1], starts[1][0], starts[1][1], 7000])
    channel = cops.Channel(RUN, SHA, {"probe": lambda: None}, temp / "j", temp / "acks", clock=lambda: next(ticks))
    channel.open_row("BR-18")
    channel.handle(json.dumps({"v": 1, "seq": 1, "row": "BR-18", "op": "probe"}).encode())
    channel.handle(json.dumps({"v": 1, "seq": 2, "row": "BR-18", "op": "probe"}).encode())
    channel.close_row("BR-18")
    channel.seal()
    return (temp / "j").read_text()


def probes(b_after="b" * 64):
    base = {"version": 1, "runId": RUN, "candidateSha": SHA, "row": "BR-18", "fixtures": [1, 2, 3]}
    return [{**base, "phase": "before", "seq": 1, "eventId": "ev-1", "intervalNs": [1100, 1900], "storeDigests": {"2": "b" * 64}},
            {**base, "phase": "after", "seq": 2, "eventId": "ev-2", "intervalNs": [5100, 5900], "storeDigests": {"2": b_after}}]


def views():
    m = {doc["ordinal"]: doc for doc in manifest()["documents"]}
    entity = manifest()["entity"]
    a, b, c = m[1], m[2], m[3]

    def search(*pairs):
        return [{"mode": mode, "query": query, "status": 200, "body": body}
                for query, body in pairs for mode in ("CHUNKS", "CHUNKS_LEXICAL")]
    before = {
        "A": {"credential": 1, "dataset": 1, "graph": {"status": 200, "body": f"{entity} {a['edgeTarget']} {c['edgeTarget']}"},
              "search": search((a["marker"], a["text"]))},
        "B": {"credential": 2, "dataset": 2, "graph": {"status": 200, "body": f"{entity} {b['edgeTarget']}"},
              "search": search((b["marker"], b["text"]))}}
    after = {
        "A": {"credential": 1, "dataset": 1, "graph": {"status": 200, "body": f"{c['edgeTarget']}"},
              "search": search((b["marker"], "[]"), (a["marker"], "[]"), (c["marker"], c["text"]))},
        "B": {"credential": 2, "dataset": 2, "graph": {"status": 200, "body": f"{entity} {b['edgeTarget']}"},
              "search": search((b["marker"], b["text"]))}}
    return {"runId": RUN, "candidateSha": SHA, "before": before, "after": after, "aReadsB": {"status": 403, "body": "{}"},
            "entityFateA": {"fate": "absent", "evidence": "e" * 64}}


class Br18(unittest.TestCase):
    def test_manifest_pins_a_shared_entity_and_an_independent_control_document(self):
        parts = br18["validate_manifest"](manifest())
        self.assertEqual((parts["A"], parts["B"], parts["control"]["ordinal"]), (1, 2, 3))

    def test_control_document_must_not_share_the_entity(self):
        bad = manifest()
        bad["documents"][2]["text"] += " " + bad["entity"]
        self.assertEqual(code(self, br18["validate_manifest"], bad), "br18_manifest_control_not_independent")

    def test_both_shared_documents_must_name_the_entity(self):
        bad = manifest()
        bad["documents"][1]["text"] = bad["documents"][1]["text"].replace(bad["entity"], "Someone Else")
        self.assertEqual(code(self, br18["validate_manifest"], bad), "br18_manifest_entity")

    def test_probes_bind_to_their_journal_ops_and_the_manifest(self):
        journal = probe_journal()
        self.assertTrue(br18["validate_probes"](probes(), manifest(), journal, RUN, SHA))
        self.assertFalse(br18["validate_probes"](probes("c" * 64), manifest(), journal, RUN, SHA))

    def test_a_probe_outside_its_operation_window_is_refused(self):
        moved = probes()
        moved[1]["intervalNs"] = [4000, 5900]
        self.assertEqual(code(self, br18["validate_probes"], moved, manifest(), probe_journal(), RUN, SHA), "br18_probe_outside_op")

    def test_a_probe_naming_a_fixture_outside_the_manifest_is_refused(self):
        bad = probes()
        bad[0]["fixtures"] = [1, 9]
        self.assertEqual(code(self, br18["validate_probes"], bad, manifest(), probe_journal(), RUN, SHA), "br18_probe_fixtures")

    def test_a_probe_of_another_run_or_out_of_order_is_refused(self):
        other = probes()
        other[0]["runId"] = "brain-real-999-1"
        self.assertEqual(code(self, br18["validate_probes"], other, manifest(), probe_journal(), RUN, SHA), "br18_probe_other_run")
        swapped = probes()[::-1]
        self.assertEqual(code(self, br18["validate_probes"], swapped, manifest(), probe_journal(), RUN, SHA), "br18_probe_binding")

    def test_survival_in_b_and_no_exposure_in_a_pass(self):
        self.assertEqual(br18["judge"](manifest(), views(), True, RUN, SHA), {"runId": RUN, "candidateSha": SHA, "verdict": "pass", "code": None, "entityFateA": "absent"})

    def test_entity_not_extracted_keeps_the_row_blocked(self):
        observed = views()
        observed["before"]["B"]["graph"]["body"] = "nothing"
        self.assertEqual(br18["judge"](manifest(), observed, True, RUN, SHA)["code"], "shared_entity_not_extracted")

    def test_mutation_deleting_b_breaks_survival(self):
        observed = views()
        for item in observed["after"]["B"]["search"]:
            item["body"] = "[]"
        self.assertEqual(br18["judge"](manifest(), observed, True, RUN, SHA)["code"], "b_survival_lost")
        self.assertEqual(br18["judge"](manifest(), views(), False, RUN, SHA)["code"], "b_store_changed")

    def test_mutation_b_marker_in_a_breaks_exposure_even_with_b_intact(self):
        observed = views()
        b = manifest()["documents"][1]
        observed["after"]["A"]["search"][0]["body"] = b["text"]
        self.assertEqual(br18["judge"](manifest(), observed, True, RUN, SHA)["code"], "b_exposed_in_a")

    def test_the_deleted_a_document_must_be_gone_and_the_control_document_kept(self):
        a, c = manifest()["documents"][0], manifest()["documents"][2]
        visible = views()
        visible["after"]["A"]["graph"]["body"] += " " + a["edgeTarget"]
        self.assertEqual(br18["judge"](manifest(), visible, True, RUN, SHA)["code"], "a_deleted_document_visible")
        missing = views()
        missing["after"]["A"]["graph"]["body"] = "empty"
        self.assertEqual(br18["judge"](manifest(), missing, True, RUN, SHA)["code"], "a_control_missing")
        self.assertIn(c["edgeTarget"], views()["after"]["A"]["graph"]["body"])

    def test_views_must_use_each_owners_own_credential_and_dataset(self):
        observed = views()
        observed["after"]["A"]["credential"] = 2
        self.assertEqual(code(self, br18["judge"], manifest(), observed, True, RUN, SHA), "br18_wrong_principal")

    def test_entity_fate_must_match_the_graph(self):
        observed = views()
        observed["entityFateA"]["fate"] = "orphan"
        self.assertEqual(code(self, br18["judge"], manifest(), observed, True, RUN, SHA), "br18_entity_fate")

    def test_a_reading_b_directly_fails(self):
        observed = views()
        observed["aReadsB"] = {"status": 200, "body": manifest()["documents"][1]["marker"]}
        self.assertEqual(br18["judge"](manifest(), observed, True, RUN, SHA)["code"], "a_reads_b")


# ---------------------------------------------------------------- one test per refusal or verdict code
# Each case returns the code it produced; `Codes.test_<module>__<code>` asserts it. The mutation
# sweep neutralises every line that emits that code in that module and requires this test to fail.

OTHER = "brain-real-999-1"


def produced(call, *args):
    try:
        result = call(*args)
    except Exception as error:  # noqa: BLE001 - the code is the assertion
        return getattr(error, "code", repr(error))
    # A call that returns normally where a refusal was expected reports "accepted".
    if result is None:
        return "accepted"
    return result.get("code", "accepted") if type(result) is dict else result


def edit_contract(change):
    value = contract()
    change(value)
    return produced(side["validate_contract"], value)


def served(doc, path_count=None, raw=None):
    raw = raw if raw is not None else json.dumps(doc).encode()
    pinned = contract()
    pinned["openApi"] = {"sha256": hashlib.sha256(raw).hexdigest(), "pathCount": path_count or len(doc["paths"])}
    return produced(side["check_served"], pinned, raw)


def judged(op_id="SD-01", change=None, **cell_kw):
    op = classified(op_id)
    observations = cell(op, **cell_kw)
    if change:
        change(op, observations)
    return produced(side["judge_cell"], op, observations, FIXTURE, RUN, SHA)


def complete_contract():
    value = contract()
    value["inventory"], value["unenumerated"] = "complete", []
    for op in value["operations"]:
        op.update(state="classified", method=op["method"] or "POST", **{"class": op["class"] or "dataset-path"},
                  oracle=op["oracle"] or "marker", owner=op["owner"] or [200], foreign=op["foreign"] or [403])
    return value


def row_with(verdicts, value=None):
    return produced(side["judge_row"], value or complete_contract(), "BR-15", verdicts, RUN, SHA)


def all_pass():
    return [{"runId": RUN, "candidateSha": SHA, "id": op["id"], "verdict": "pass", "code": None}
            for op in contract()["operations"]]


KEY = secrets.token_hex(32)


def resign(header_obj, claims):
    header = b64(json.dumps(header_obj).encode())
    payload = b64(json.dumps(claims).encode())
    return f"{header}.{payload}." + b64(hmac.new(KEY.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest())


def paired(**claims):
    return produced(jwt["make_pair"], issue(KEY, **claims), KEY, AUDIENCE, SUB, fingerprint, NOW)


def pair_check(change):
    token = issue(KEY)
    pair = jwt["make_pair"](token, KEY, AUDIENCE, SUB, fingerprint, NOW)
    pair = change(token, pair)
    return produced(jwt["verify_pair"], token, pair, KEY, NOW, RUN, SHA)


def br16(change=None, revocation=None):
    comparisons = [surface(name) for name in jwt["SURFACES"]]
    revocation = copy.deepcopy(revocation or REVOCATION)
    if change:
        change(comparisons, revocation)
    return produced(jwt["judge_observations"], comparisons, revocation, RUN, SHA)


def scratch_case(action):
    temp = Path(tempfile.mkdtemp())
    clock = [1000.0]
    try:
        return produced(action, temp, clock)
    finally:
        os.system(f"chmod -R u+rwx '{temp}' 2>/dev/null; rm -rf '{temp}'")


def manifest_case(change):
    value = manifest()
    change(value)
    return produced(br18["validate_manifest"], value)


def probe_case(change=None, journal=None):
    records = probes()
    if change:
        change(records)
    return produced(br18["validate_probes"], records, manifest(), journal or probe_journal(), RUN, SHA)


def one_probe_journal():
    temp = Path(tempfile.mkdtemp())
    (temp / "acks").mkdir()
    channel = cops.Channel(RUN, SHA, {"probe": lambda: None}, temp / "j", temp / "acks")
    channel.open_row("BR-18")
    channel.handle(json.dumps({"v": 1, "seq": 1, "row": "BR-18", "op": "probe"}).encode())
    channel.close_row("BR-18")
    channel.seal()
    return (temp / "j").read_text()


def judge_case(change=None, store_unchanged=True):
    observed = views()
    if change:
        change(observed)
    return produced(br18["judge"], manifest(), observed, store_unchanged, RUN, SHA)


def _ops(value):
    return value["operations"]


M = {doc["ordinal"]: doc for doc in br18["load_manifest"]()["documents"]}
CASES = {
    # side_door.py
    ("side_door", "side_door_contract_shape"): lambda: edit_contract(lambda c: c.update(extra=1)),
    ("side_door", "side_door_openapi_pin"): lambda: edit_contract(lambda c: c["openApi"].update(sha256="x")),
    ("side_door", "side_door_scope"): lambda: edit_contract(lambda c: c.update(scope=[])),
    ("side_door", "side_door_inventory"): lambda: edit_contract(lambda c: c.update(inventory="complete")),
    ("side_door", "side_door_operations"): lambda: edit_contract(lambda c: c.update(operations=[])),
    ("side_door", "side_door_operation_shape"): lambda: edit_contract(lambda c: _ops(c)[0].update(extra=1)),
    ("side_door", "side_door_out_of_scope"): lambda: edit_contract(lambda c: _ops(c)[0].update(path="/api/v1/health")),
    ("side_door", "side_door_duplicate_operation"): lambda: edit_contract(lambda c: _ops(c).append({**_ops(c)[0], "id": "SD-99"})),
    ("side_door", "side_door_method_invented"): lambda: edit_contract(lambda c: _ops(c)[9].update(method="DELETE")),
    ("side_door", "side_door_foreign_success_targeted"): lambda: edit_contract(lambda c: _ops(c)[0].update(foreign=[200])),
    ("side_door", "side_door_unclassified_cell"): lambda: edit_contract(lambda c: _ops(c)[0].update(oracle=None)),
    ("side_door", "openapi_digest_mismatch"): lambda: produced(side["check_served"], contract(), b"{}"),
    ("side_door", "openapi_unreadable"): lambda: served({"paths": {}}, path_count=1, raw=b"not json"),
    ("side_door", "openapi_path_count"): lambda: served({"paths": {"/api/v1/visualize": {"get": {}}}}, path_count=5),
    ("side_door", "operation_unclassified"): lambda: served({"paths": {"/api/v1/datasets": {"get": {}}}})[0].split(":")[0],
    ("side_door", "operation_not_served"): lambda: served({"paths": {"/api/v1/other": {"get": {}}}})[0].split(":")[0],
    ("side_door", "invalid_run_binding"): lambda: produced(side["judge_cell"], classified(), cell(classified()), FIXTURE, "run-1", SHA),
    ("side_door", "cell_observation_shape"): lambda: judged(change=lambda op, o: o.pop()),
    ("side_door", "cell_other_run"): lambda: judged(change=lambda op, o: o[1].update(runId=OTHER)),
    ("side_door", "cell_order"): lambda: judged(change=lambda op, o: o.reverse()),
    ("side_door", "cell_binding"): lambda: sorted({judged(change=lambda op, o, k=k, v=v: o[1].update({k: v}))
                                                   for k, v in (("method", "POST"), ("path", "/api/v1/visualize"),
                                                                ("objectId", "other"), ("grantRevision", 8))}),
    ("side_door", "unexpected_5xx"): lambda: judged(foreign_status=502),
    ("side_door", "owner_positive_missing"): lambda: judged(owner_body="{}"),
    ("side_door", "foreign_disclosure"): lambda: judged(foreign_status=403, foreign_body=FIXTURE["objectId"]),
    ("side_door", "foreign_status"): lambda: judged(foreign_status=404),
    ("side_door", "owner_readback_lost"): lambda: judged(after_body="{}"),
    ("side_door", "foreign_positive_missing"): lambda: judged("SD-08", change=lambda op, o: op.update(state="classified"),
                                                              foreign_status=200, foreign_body="[]"),
    ("side_door", "row_other_run"): lambda: row_with([{**all_pass()[0], "runId": OTHER}]),
    ("side_door", "row_duplicate_cell"): lambda: row_with(all_pass() + all_pass()[:1]),
    ("side_door", "row_extra_cell"): lambda: row_with(all_pass() + [{**all_pass()[0], "id": "SD-99"}]),
    ("side_door", "side_door_cell_failed"): lambda: row_with(all_pass()[:-1] + [{**all_pass()[-1], "verdict": "fail"}]),
    ("side_door", "side_door_inventory_incomplete"): lambda: row_with(all_pass(), contract()),
    ("side_door", "side_door_cell_unresolved"): lambda: row_with(all_pass()[:-1]),
    # jwt_fixture.py
    ("jwt_fixture", "token_shape"): lambda: produced(jwt["make_pair"], "a.b", KEY, AUDIENCE, SUB, fingerprint, NOW),
    ("jwt_fixture", "token_algorithm"): lambda: produced(jwt["make_pair"], resign({"alg": "HS512"}, claims_of(issue(KEY))),
                                                         KEY, AUDIENCE, SUB, fingerprint, NOW),
    ("jwt_fixture", "token_signature"): lambda: produced(jwt["make_pair"], issue(secrets.token_hex(32)), KEY, AUDIENCE, SUB,
                                                         fingerprint, NOW),
    ("jwt_fixture", "input_claims_missing"): lambda: sorted({
        produced(jwt["make_pair"], resign({"alg": "HS256", "typ": "JWT"}, {k: v for k, v in claims_of(issue(KEY)).items() if k != drop}),
                 KEY, AUDIENCE, SUB, fingerprint, NOW) for drop in ("sub", "aud", "pwd", "exp")} | {paired(exp=True)}),
    ("jwt_fixture", "input_wrong_principal"): lambda: paired(sub="other"),
    ("jwt_fixture", "input_wrong_audience"): lambda: paired(aud="other"),
    ("jwt_fixture", "input_expired"): lambda: produced(jwt["verify_input"], issue(KEY, exp=NOW + 1), KEY, AUDIENCE, SUB,
                                                       fingerprint, NOW),
    ("jwt_fixture", "input_password_binding"): lambda: paired(pwd="0" * 64),
    ("jwt_fixture", "key_not_per_run_test_key"): lambda: produced(jwt["make_pair"], issue(KEY), KEY.upper(), AUDIENCE, SUB,
                                                                  fingerprint, NOW),
    ("jwt_fixture", "invalid_run_binding"): lambda: produced(jwt["verify_pair"], issue(KEY), {}, KEY, NOW, RUN, "abc"),
    ("jwt_fixture", "pair_shape"): lambda: pair_check(lambda token, pair: {"live": pair["live"]}),
    ("jwt_fixture", "pair_signature"): lambda: pair_check(lambda token, pair: {**pair, "live": pair["live"][:-2] + "AA"}),
    ("jwt_fixture", "pair_header_changed"): lambda: pair_check(lambda token, pair: {
        **pair, "live": resign({"alg": "HS256"}, claims_of(pair["live"]))}),
    ("jwt_fixture", "pair_claims_changed"): lambda: pair_check(lambda token, pair: {
        **pair, "live": resign({"alg": "HS256", "typ": "JWT"}, {**claims_of(pair["live"]), "scope": "brain:write"})}),
    ("jwt_fixture", "expired_slot_not_expired"): lambda: pair_check(lambda token, pair: {**pair, "expired": pair["live"]}),
    ("jwt_fixture", "live_slot_lifetime"): lambda: pair_check(lambda token, pair: {
        **pair, "live": resign({"alg": "HS256", "typ": "JWT"}, {**claims_of(pair["live"]), "exp": NOW + 600})}),
    ("jwt_fixture", "br16_surfaces"): lambda: br16(lambda c, r: c.pop()),
    ("jwt_fixture", "br16_observation_shape"): lambda: br16(lambda c, r: c[0].update(extra=1)),
    ("jwt_fixture", "br16_other_run"): lambda: br16(lambda c, r: c[0].update(runId=OTHER)),
    ("jwt_fixture", "br16_not_same_request"): lambda: br16(lambda c, r: c[0]["expired"].update(objectId="other")),
    ("jwt_fixture", "br16_live_positive_missing"): lambda: br16(lambda c, r: c[1]["live"].update(hits=0)),
    ("jwt_fixture", "unexpected_5xx"): lambda: br16(lambda c, r: c[2]["expired"].update(status=503)),
    ("jwt_fixture", "br16_expired_disclosed"): lambda: br16(lambda c, r: c[3]["expired"].update(hits=1)),
    ("jwt_fixture", "br16_expired_status"): lambda: br16(lambda c, r: c[3]["expired"].update(status=403)),
    ("jwt_fixture", "br16_revocation_shape"): lambda: br16(lambda c, r: r.pop("granted")),
    ("jwt_fixture", "br16_revoke_positive_missing"): lambda: br16(lambda c, r: r["granted"].update(markerFound=False)),
    ("jwt_fixture", "br16_revoked_token_reads"): lambda: br16(lambda c, r: r["revoked"].update(status=200, markerFound=True)),
    # fixture_scratch.py
    ("fixture_scratch", "scratch_binding"): lambda: scratch_case(
        lambda temp, clock: scratch["FixtureScratch"](temp / "s", temp / "inv", "run-1", "BR-16")),
    ("fixture_scratch", "scratch_entry"): lambda: scratch_case(
        lambda temp, clock: scratch["FixtureScratch"](temp / "s", temp / "inv", RUN, "BR-16").put("journal", "x", b"x")),
    ("fixture_scratch", "scratch_ttl_expired"): lambda: scratch_case(lambda temp, clock: (
        lambda box: (clock.__setitem__(0, 1000.0 + scratch["TTL_S"] + 1), box.put("ack", "x", b"x")))(
        scratch["FixtureScratch"](temp / "s", temp / "inv", RUN, "BR-16", clock=lambda: clock[0]))),
    ("fixture_scratch", "scratch_not_registered"): lambda: scratch_case(lambda temp, clock: (
        lambda box: ((temp / "inv").unlink(), box.put("ack", "x", b"x")))(
        scratch["FixtureScratch"](temp / "s", temp / "inv", RUN, "BR-16"))),
    ("fixture_scratch", "secret_in_evidence"): lambda: produced(scratch["scan_for_secrets"], {"log": "k=" + KEY}, [KEY]).split(":")[0],  # noqa: E501
    # br18.py
    ("br18", "br18_manifest_shape"): lambda: manifest_case(lambda m: m.update(corpus="real")),
    ("br18", "br18_manifest_owners"): lambda: manifest_case(lambda m: m["datasets"][1].update(ownerOrdinal=1)),
    ("br18", "br18_manifest_documents"): lambda: manifest_case(lambda m: m["documents"][2].update(dataset=2)),
    ("br18", "br18_manifest_markers"): lambda: manifest_case(lambda m: m["documents"][2].update(marker=M[1]["marker"])),
    ("br18", "br18_manifest_entity"): lambda: manifest_case(lambda m: m["documents"][0].update(text=M[1]["text"].replace(m["entity"], "X"))),
    ("br18", "br18_manifest_control_not_independent"): lambda: manifest_case(
        lambda m: m["documents"][2].update(text=M[3]["text"] + " " + M[2]["marker"])),
    ("br18", "br18_manifest_edges"): lambda: manifest_case(lambda m: m["documents"][2].update(text=M[3]["text"] + " Tessaly Cove")),
    ("br18", "br18_manifest_delete"): lambda: manifest_case(lambda m: m["delete"].update(document=2)),
    ("br18", "invalid_run_binding"): lambda: produced(br18["validate_probes"], probes(), manifest(), probe_journal(), "x", SHA),
    ("br18", "br18_journal_plan"): lambda: probe_case(journal=one_probe_journal()),
    ("br18", "br18_probe_count"): lambda: probe_case(lambda r: r.pop()),
    ("br18", "br18_probe_shape"): lambda: probe_case(lambda r: r[0].update(extra=1)),
    ("br18", "br18_probe_other_run"): lambda: probe_case(lambda r: r[1].update(candidateSha="b" * 40)),
    ("br18", "br18_probe_binding"): lambda: probe_case(lambda r: r[1].update(seq=1)),
    ("br18", "br18_probe_outside_op"): lambda: probe_case(lambda r: r[0].update(intervalNs=[900, 1900])),
    ("br18", "br18_probe_fixtures"): lambda: probe_case(lambda r: r[0].update(fixtures=[4])),
    ("br18", "br18_probe_store_digest"): lambda: probe_case(lambda r: r[0].update(storeDigests={"1": "b" * 64})),
    ("br18", "br18_observation_shape"): lambda: judge_case(lambda o: o.pop("aReadsB")),
    ("br18", "br18_other_run"): lambda: judge_case(lambda o: o.update(runId=OTHER)),
    ("br18", "br18_wrong_principal"): lambda: judge_case(lambda o: o["before"]["B"].update(dataset=1)),
    ("br18", "br18_search_missing"): lambda: judge_case(lambda o: o["after"]["A"]["search"].pop()),
    ("br18", "shared_entity_not_extracted"): lambda: judge_case(lambda o: o["before"]["A"]["graph"].update(body="none")),
    ("br18", "br18_baseline_missing"): lambda: judge_case(
        lambda o: o["before"]["A"]["graph"].update(body=br18["load_manifest"]()["entity"])),
    ("br18", "b_store_changed"): lambda: judge_case(store_unchanged=False),
    ("br18", "b_survival_lost"): lambda: judge_case(lambda o: o["after"]["B"]["graph"].update(status=404)),
    ("br18", "b_exposed_in_a"): lambda: judge_case(lambda o: o["after"]["A"]["graph"].update(
        body=o["after"]["A"]["graph"]["body"] + " Vardel Hollow")),
    ("br18", "a_deleted_document_visible"): lambda: judge_case(lambda o: o["after"]["A"]["search"][2].update(body=M[1]["marker"])),
    ("br18", "a_control_missing"): lambda: judge_case(lambda o: o["after"]["A"]["search"][4].update(status=403)),
    ("br18", "a_reads_b"): lambda: judge_case(lambda o: o["aReadsB"].update(status=200)),
    ("br18", "br18_entity_fate"): lambda: judge_case(lambda o: o["entityFateA"].update(evidence="nope")),
}


class Codes(unittest.TestCase):
    pass


for (_module, _code), _case in CASES.items():
    def _test(self, case=_case, expected=_code):
        got = case()
        self.assertEqual(got if type(got) is not list else (got[0] if len(got) == 1 else got), expected)
    setattr(Codes, f"test_{_module}__{_code}", _test)


class Br18Journal(unittest.TestCase):
    def test_an_unsealed_or_tampered_journal_refuses_the_probes(self):
        journal = probe_journal()
        self.assertEqual(probe_case(journal="\n".join(journal.splitlines()[:-1])), "journal_not_sealed")
        self.assertEqual(probe_case(journal=journal.replace('"seq":2', '"seq":3', 1)), "journal_chain_broken")


class Dormancy(unittest.TestCase):
    def test_shipped_policy_still_selects_legacy(self):
        self.assertEqual(cops.select_contract(here / "contract-policy.json"), "legacy")


if __name__ == "__main__":
    unittest.main()
