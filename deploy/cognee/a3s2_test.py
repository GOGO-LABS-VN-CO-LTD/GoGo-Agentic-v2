"""Offline tests for A3 S2: side-door contract, BR-16 twin fixture, protected cleanup, trusted executors,
BR-18 manifest, probes and oracle.

No host, Docker or network access. Keys are generated per test run; no token is committed. A
failing assertion never prints a token or token fragment (A3S2-F-11): token comparisons use
booleans with fixed messages, and `produced` returns only a code or a fixed sentinel.
"""

import base64
import copy
import hashlib
import hmac
import json
import os
import runpy
import secrets
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

here = Path(__file__).resolve().parent
side = runpy.run_path(str(here / "side_door.py"))
jwt = runpy.run_path(str(here / "jwt_fixture.py"))
scratch = runpy.run_path(str(here / "fixture_scratch.py"))
br18 = runpy.run_path(str(here / "br18.py"))
execs = runpy.run_path(str(here / "s2_executors.py"))
cops = side["cops"]
binder = side["binder"]
RUN, SHA, OTHER = "brain-real-123-1", "a" * 40, "brain-real-999-1"
ENV = {"kind": "unit", "host": "offline-unit", "topologyDigest": "0" * 64}
BOUND = binder.binding(RUN, SHA, ENV)


def produced(call, *args, **kwargs):
    """The refusal or verdict code only. Never an exception text or a return value (A3S2-F-11)."""
    try:
        result = call(*args, **kwargs)
    except Exception as error:  # noqa: BLE001 - the code is the assertion
        code = getattr(error, "code", None)
        return code if type(code) is str else f"raised:{type(error).__name__}"
    if result is None:
        return "accepted"
    if type(result) is dict:
        return result.get("code", "accepted") if result.get("code") is not None or "verdict" not in result else "pass"
    if type(result) is list:
        return result
    return "accepted"


def temp_dir(test):
    path = Path(tempfile.mkdtemp())
    test.addCleanup(lambda: (os.system(f"chmod -R u+rwx '{path}' 2>/dev/null"), shutil.rmtree(path, ignore_errors=True)))
    return path


# ---------------------------------------------------------------- side-door contract

def contract():
    return side["load_contract"]()


def op_of(op_id="SD-01", state="classified", **change):
    op = copy.deepcopy(next(op for op in contract()["operations"] if op["id"] == op_id))
    op.update(state=state, **change)
    return op


MARKERS = {"marker": "SD-MARKER-OWNER-1", "objectId": "0d1c2b3a-0000-4000-8000-000000000001", "foreignMarker": "SD-MARKER-FOREIGN-2"}
EXPECT = {"objectId": MARKERS["objectId"], "ownerOrdinal": 1, "foreignOrdinal": 2, "countBaseline": 1, "countDelta": 2}
OWNER_BODY = f'{{"nodes":["{MARKERS["marker"]}","{MARKERS["objectId"]}"],"count":3}}'


def raw(op, phase, principal, status, body, **change):
    return {"phase": phase, "principal": principal, "credentialOrdinal": 2 if principal == "foreign" else 1,
            "method": op["method"], "path": op["path"], "objectId": MARKERS["objectId"], "grantRevision": 7,
            "query": {"dataset_id": MARKERS["objectId"]}, "requestBody": None, "status": status, "responseBody": body, **change}


def facts(op, foreign_status=403, foreign_body='{"detail":"forbidden"}', owner_body=OWNER_BODY, after_body=None, extra=None):
    rows = [raw(op, "owner-before", "owner", 200, owner_body), raw(op, "foreign", "foreign", foreign_status, foreign_body),
            raw(op, "owner-after", "owner", 200, owner_body if after_body is None else after_body)] + (extra or [])
    return [side["observe"](op, item, MARKERS, BOUND) for item in rows]


def judge(op, observed, proof=None, expect=EXPECT, *, readback=None):
    return side["judge_cell"](op, observed, expect, BOUND, proof, readback=readback)


def audit_proof(observed):
    return {"kind": "provider-audit", "objectId": MARKERS["objectId"], "caller": 2, "decision": "deny", "auditDigest": "d" * 64,
            "requestDigest": observed[1]["requestDigest"], "grantRevision": observed[1]["grantRevision"]}


def acl_cycle(op, render=None, deny=None, render_status=200, render_body=OWNER_BODY, deny_body='{"detail":"conflict"}',
              revoke_revision=9, query=None):
    """grant (revision 8) -> foreign render -> revoke (revision 9) -> foreign deny, as observed facts."""
    change = {} if query is None else {"query": query}
    seen = side["observe"](op, raw(op, "acl-render", "foreign", render_status, render_body, grantRevision=8, **change), MARKERS, BOUND)
    denied = side["observe"](op, raw(op, "acl-deny", "foreign", 409, deny_body, grantRevision=9, **change), MARKERS, BOUND)
    return {"kind": "grant-cycle", "objectId": MARKERS["objectId"], "caller": 2,
            "steps": [{"step": "grant", "grantRevision": 8}, {**seen, **(render or {})},
                      {"step": "revoke", "grantRevision": revoke_revision}, {**denied, **(deny or {})}]}


def complete_contract():
    value = contract()
    value["inventory"], value["unenumerated"] = "complete", []
    for op in value["operations"]:
        op.update(state="classified", method=op["method"] or "POST", **{"class": op["class"] or "dataset-path"},
                  oracle="marker", oracleField=None, owner=op["owner"] or [200], foreign=op["foreign"] or [403])
    return value


def served_doc(value, extra=None):
    paths = {}
    for op in value["operations"]:
        paths.setdefault(op["path"], {})[op["method"].lower()] = {}
    for path, method in extra or []:
        paths.setdefault(path, {})[method] = {}
    raw_bytes = json.dumps({"openapi": "3.1.0", "paths": paths}).encode()
    value["openApi"] = {"sha256": hashlib.sha256(raw_bytes).hexdigest(), "pathCount": len(paths)}
    return raw_bytes


def passing_cells(value):
    own = f'[{{"name":"{MARKERS["foreignMarker"]}"}}]'
    return {op["id"]: {"facts": facts(op, 200, own) if op["class"] == "caller-scoped" else facts(op), "expect": EXPECT,
                       "aclProof": None} for op in value["operations"]}


class SideDoorContract(unittest.TestCase):
    def test_shipped_contract_pins_openapi_and_no_cell_is_classified(self):
        shipped = contract()
        self.assertEqual(shipped["openApi"]["sha256"], "03806e124e1c1b7ebde3546155f9fa0beb29217879324006555c29188fdfdc01")
        blocked = dict(side["validate_contract"](shipped))
        self.assertEqual(len(blocked), 17)
        self.assertEqual({blocked[i] for i in ("SD-01", "SD-02", "SD-03", "SD-04", "SD-05", "SD-06", "SD-07")}, {"cell_status_observed"})
        self.assertEqual((blocked["SD-08"], blocked["SD-09"]), ("cell_unresolved", "cell_unresolved"))
        self.assertEqual({blocked[i] for i in ("SD-10", "SD-11", "SD-12", "SD-13")}, {"cell_method_unprobed"})
        self.assertEqual({blocked[i] for i in ("SD-14", "SD-15", "SD-16", "SD-17")}, {"cell_params_unprobed"})
        self.assertEqual([f["family"] for f in shipped["unenumerated"]][:2], ["dataset-list", "search"])

    def test_without_captured_served_bytes_the_rows_stay_blocked(self):
        for row in ("BR-15", "BR-26"):
            self.assertEqual(side["judge_row"](contract(), row, None, {}, BOUND)["code"], "served_openapi_not_captured")

    def test_f01_a_relabelled_complete_contract_cannot_pass_against_the_served_set(self):
        value = complete_contract()
        raw_bytes = served_doc(value, extra=[("/api/v1/provenance/export", "get")])
        self.assertEqual(produced(side["judge_row"], value, "BR-15", raw_bytes, passing_cells(value), BOUND),
                         "side_door_served_mismatch")
        exact = complete_contract()
        exact_bytes = served_doc(exact)
        self.assertEqual(side["judge_row"](exact, "BR-15", exact_bytes, passing_cells(exact), BOUND)["verdict"], "pass")
        cells = passing_cells(exact)
        cells.pop("SD-17")
        self.assertEqual(side["judge_row"](exact, "BR-26", exact_bytes, cells, BOUND)["code"], "side_door_cell_unresolved")

    def test_f01_a_row_without_operations_or_an_operation_outside_a_row_is_refused(self):
        self.assertEqual(produced(side["judge_row"], complete_contract(), "BR-99", None, {}, BOUND), "row_has_no_cells")
        value = contract()
        value["operations"][0]["rows"] = ["BR-15"]
        self.assertEqual(produced(side["validate_contract"], value), "side_door_row_coverage")

    def test_enumerate_served_lists_method_params_and_body_for_the_reprobe(self):
        doc = {"paths": {"/api/v1/datasets/{dataset_id}/sparql": {"parameters": [{"name": "dataset_id", "in": "path"}],
                                                                   "post": {"requestBody": {"required": True}}},
                         "/api/v1/visualize/json": {"get": {"parameters": [{"name": "dataset_id", "in": "query", "required": True}]}},
                         "/api/v1/health": {"get": {}}}}
        raw_bytes = json.dumps(doc).encode()
        plan = side["enumerate_served"](raw_bytes, contract()["scope"], hashlib.sha256(raw_bytes).hexdigest())
        self.assertEqual(plan, [
            {"method": "POST", "path": "/api/v1/datasets/{dataset_id}/sparql", "requiredPath": ["dataset_id"],
             "requiredQuery": [], "bodyRequired": True, "deprecated": False},
            {"method": "GET", "path": "/api/v1/visualize/json", "requiredPath": [], "requiredQuery": ["dataset_id"],
             "bodyRequired": False, "deprecated": False}])
        self.assertEqual(produced(side["enumerate_served"], raw_bytes, contract()["scope"], "0" * 64), "openapi_digest_mismatch")

    def test_f02_the_count_oracle_reads_only_its_field_and_needs_the_seeded_delta(self):
        op = op_of("SD-03", oracle="count", oracleField="count")
        wrong_field = '{"count":0,"other":3}'
        self.assertEqual(judge(op, facts(op, owner_body=wrong_field, after_body=wrong_field))["code"], "owner_positive_missing")
        self.assertEqual(judge(op, facts(op, owner_body='{"count":3}', after_body='{"count":3}'))["verdict"], "pass")
        self.assertEqual(judge(op, facts(op, owner_body='{"count":3}'), expect={**EXPECT, "countDelta": 0})["code"],
                         "owner_positive_missing")
        missing = op_of("SD-03", oracle="count", oracleField=None)
        value = contract()
        value["operations"][2] = missing
        self.assertEqual(produced(side["validate_contract"], value), "side_door_count_field_missing")

    def test_f02_cells_bind_the_real_request_and_the_credential_identity(self):
        op = op_of()
        moved = facts(op)
        moved[1]["requestDigest"] = "f" * 64
        self.assertEqual(produced(judge, op, moved), "cell_binding")
        swapped = facts(op)
        swapped[1]["credentialOrdinal"] = 1
        self.assertEqual(produced(judge, op, swapped), "cell_identity")

    def test_f02_a_destructive_cell_needs_the_owner_operation_and_its_effect(self):
        op = op_of("SD-10", method="DELETE", **{"class": "destructive"}, oracle="marker", owner=[200], foreign=[403])
        read = op_of("SD-01")
        before = side["observe"](read, raw(read, "owner-before", "owner", 200, OWNER_BODY), MARKERS, BOUND)
        foreign = side["observe"](op, raw(op, "foreign", "foreign", 403, "{}"), MARKERS, BOUND)
        after = side["observe"](read, raw(read, "owner-after", "owner", 200, OWNER_BODY), MARKERS, BOUND)
        operation = side["observe"](op, raw(op, "owner-operation", "owner", 200, "{}"), MARKERS, BOUND)
        gone = side["observe"](read, raw(read, "owner-impact", "owner", 200, '{"nodes":[]}'), MARKERS, BOUND)
        still = side["observe"](read, raw(read, "owner-impact", "owner", 200, OWNER_BODY), MARKERS, BOUND)
        self.assertEqual(judge(op, [before, foreign, after, operation, gone])["verdict"], "pass")
        self.assertEqual(judge(op, [before, foreign, after, operation, still])["code"], "destructive_no_effect")

    def test_f03_observed_disclosure_fails_even_without_owner_positive_or_classification(self):
        op = op_of()
        leak = f'{{"nodes":["{MARKERS["marker"]}"]}}'
        self.assertEqual(judge(op, facts(op, 200, leak, owner_body="{}"))["code"], "foreign_disclosure")
        unresolved = op_of("SD-08", state="unresolved")
        self.assertEqual(judge(unresolved, facts(unresolved, 200, leak))["code"], "foreign_disclosure")
        self.assertEqual(judge(unresolved, facts(unresolved, 200, "[]"))["code"], "cell_unresolved")

    def test_f03_visualize_409_needs_an_acl_proof_for_the_exact_object(self):
        op = op_of("SD-06")
        observed = facts(op, 409, '{"detail":"conflict"}')
        self.assertEqual(judge(op, observed)["code"], "ambiguous_409")
        audit = audit_proof(observed)
        passed = judge(op, observed, audit)
        self.assertEqual((passed["verdict"], passed["aclProofDigest"]), ("pass", side["digest"](audit)))
        cycle = acl_cycle(op)
        self.assertEqual(judge(op, observed, cycle)["verdict"], "pass")
        self.assertEqual(judge(op, observed, {**audit, "objectId": "other"})["code"], "ambiguous_409")
        render_error = acl_cycle(op, render_status=500)
        self.assertEqual(judge(op, observed, render_error)["code"], "ambiguous_409")
        self.assertEqual(judge(op_of("SD-01"), facts(op_of("SD-01"), 409, "{}"))["code"], "foreign_status")

    def test_f13_a_409_proof_must_be_bound_observed_facts_of_this_cell(self):
        op = op_of("SD-06")
        observed = facts(op, 409, '{"detail":"conflict"}')
        # The round-1 shape: self-declared steps and an audit digest bound to nothing.
        declared = {"kind": "grant-cycle", "objectId": MARKERS["objectId"], "caller": 2, "steps": [
            {"step": "grant"}, {"step": "render", "status": 200, "markerFound": True}, {"step": "revoke"},
            {"step": "deny", "status": 409, "markerFound": False}]}
        self.assertEqual(judge(op, observed, declared)["code"], "ambiguous_409")
        unbound_audit = {"kind": "provider-audit", "objectId": MARKERS["objectId"], "caller": 2, "decision": "deny",
                         "auditDigest": "d" * 64}
        self.assertEqual(judge(op, observed, unbound_audit)["code"], "ambiguous_409")
        self.assertEqual(judge(op, observed, {**audit_proof(observed), "requestDigest": "f" * 64})["code"], "ambiguous_409")
        self.assertEqual(judge(op, observed, {**audit_proof(observed), "grantRevision": 8})["code"], "ambiguous_409")
        other = op_of("SD-15")
        cases = {"other request": acl_cycle(op, query={"dataset_id": "another-object"}),
                 "owner credential": acl_cycle(op, render={"credentialOrdinal": 1}),
                 "other object": acl_cycle(op, deny={"objectId": "another-object"}),
                 "other route": acl_cycle(op, render={"path": other["path"]}),
                 "other environment": acl_cycle(op, deny={"environment": {**ENV, "host": "elsewhere"}}),
                 "render before the grant": acl_cycle(op, render={"grantRevision": 7}),
                 "revoke not after grant": acl_cycle(op, revoke_revision=8, deny={"grantRevision": 8}),
                 "deny still discloses": acl_cycle(op, deny_body=OWNER_BODY),
                 "render without marker": acl_cycle(op, render_body="{}"),
                 "untyped oracle": acl_cycle(op, deny={"markerFound": None})}
        for name, proof in cases.items():
            with self.subTest(name):
                self.assertEqual(judge(op, observed, proof)["code"], "ambiguous_409")

    def test_f16_oracle_fields_keep_their_type(self):
        op = op_of()
        for key, value in (("markerFound", None), ("objectIdFound", 0), ("foreignMarkerFound", "no"), ("countValue", "3")):
            with self.subTest(key):
                untyped = facts(op)
                untyped[1][key] = value
                self.assertEqual(produced(judge, op, untyped), "cell_observation_shape")
        self.assertEqual(judge(op, facts(op))["verdict"], "pass")

    def test_f12_a_second_record_for_one_cell_is_refused_in_either_order(self):
        for order in ("leak-first", "leak-last"):
            with self.subTest(order):
                self.assertEqual(produced(side["verify_rows_from_journal"], _row_journal(duplicate=order), *_row_journal_args()),
                                 "journal_duplicate_cell")
        self.assertEqual(side["verify_rows_from_journal"](_row_journal(), *_row_journal_args())["BR-15"]["verdict"], "pass")

    def test_cell_order_binding_and_readback(self):
        op = op_of()
        self.assertEqual(produced(judge, op, facts(op)[::-1]), "cell_order")
        revised = facts(op)
        revised[2]["grantRevision"] = 8
        self.assertEqual(produced(judge, op, revised), "cell_binding")
        self.assertEqual(judge(op, facts(op, after_body="{}"))["code"], "owner_readback_lost")
        verdict = judge(op, facts(op))
        self.assertEqual((verdict["verdict"], verdict["environment"]), ("pass", ENV))
        self.assertNotIn(MARKERS["marker"], json.dumps(verdict))

    def test_caller_scoped_list_needs_its_own_marker(self):
        op = op_of("SD-08")
        own = f'[{{"name":"{MARKERS["foreignMarker"]}"}}]'
        self.assertEqual(judge(op, facts(op, 200, own))["verdict"], "pass")
        self.assertEqual(judge(op, facts(op, 200, "[]"))["code"], "foreign_positive_missing")

    def test_caller_scoped_mutation_refuses_a_three_phase_pass_receipt(self):
        for row in side["ROWS"]:
            with self.subTest(row=row):
                value, served, cell = self.caller_mutation(row, legacy=True)
                op = value["operations"][0]
                recorded = self.recorded_mutation_pass(row, value, cell)
                self.assertEqual(self.verify_mutation(row, value, served, cell, recorded), "journal_verdict_mismatch")
                self.assertEqual(judge(op, cell["facts"], expect=cell["expect"])["code"], "destructive_positive_missing")
                blocked = {**BOUND, "row": row, "contractDigest": side["digest"](value),
                           "verdict": "blocked", "code": "side_door_cell_unresolved"}
                self.assertEqual(self.verify_mutation(row, value, served, cell, blocked),
                                 ("blocked", "side_door_cell_unresolved"))

    def test_caller_mutation_journal_refuses_mutating_readback(self):
        for row in side["ROWS"]:
            for method, path in (("DELETE", "/api/v1/search/history"), ("GET", "/api/v1/search/unapproved")):
                for phases in (("foreign", "foreign-impact"), ("owner-before", "owner-after")):
                    with self.subTest(row=row, method=method, path=path, phases=phases):
                        changes = {phase: {"method": method, "path": path} for phase in phases}
                        value, served, cell = self.caller_mutation(row, changes=changes)
                        recorded = self.recorded_mutation_pass(row, value, cell)
                        self.assertEqual(self.verify_mutation(row, value, served, cell, recorded), "cell_binding")

    def test_caller_mutation_journal_uses_classified_get_owner_status(self):
        for row in side["ROWS"]:
            with self.subTest(row=row):
                value, served, cell = self.caller_mutation(row)
                value["operations"][0]["owner"] = [204]
                recorded = self.recorded_mutation_pass(row, value, cell)
                self.assertEqual(self.verify_mutation(row, value, served, cell, recorded), ("pass", None))

    def test_caller_mutation_journal_fails_when_only_the_victim_is_deleted(self):
        for row in side["ROWS"]:
            with self.subTest(row=row):
                value, served, cell = self.caller_mutation(
                    row, bodies={"foreign-impact": "foreignMarker", "owner-after": "[]"})
                op, readback = value["operations"]
                verdict = judge(op, cell["facts"], expect=cell["expect"], readback=readback)
                self.assertEqual((verdict["verdict"], verdict["code"]), ("fail", "owner_readback_lost"))
                recorded = self.recorded_mutation_pass(row, value, cell)
                self.assertEqual(self.verify_mutation(row, value, served, cell, recorded), "journal_verdict_mismatch")
                failed = {**BOUND, "row": row, "contractDigest": side["digest"](value),
                          "verdict": "fail", "code": "side_door_cell_failed"}
                self.assertEqual(self.verify_mutation(row, value, served, cell, failed), ("fail", "side_door_cell_failed"))

    def test_caller_mutation_journal_refuses_unapproved_204_readback(self):
        for row in side["ROWS"]:
            with self.subTest(row=row):
                value, served, cell = self.caller_mutation(
                    row, changes={"foreign-impact": {"status": 204}}, bodies={"foreign-impact": ""})
                recorded = self.recorded_mutation_pass(row, value, cell)
                self.assertEqual(self.verify_mutation(row, value, served, cell, recorded), "journal_verdict_mismatch")
                failed = {**BOUND, "row": row, "contractDigest": side["digest"](value),
                          "verdict": "fail", "code": "side_door_cell_failed"}
                self.assertEqual(self.verify_mutation(row, value, served, cell, failed), ("fail", "side_door_cell_failed"))

    def test_caller_scoped_mutation_uses_all_five_response_bodies(self):
        leaks = [({phase: selector}, "foreign_disclosure")
                 for phase in ("foreign", "foreign-operation", "foreign-impact")
                 for selector in ("marker", "objectId")]
        for row in side["ROWS"]:
            for bodies, code in [({}, None), *leaks, ({"foreign-impact": "foreignMarker"}, "destructive_no_effect"),
                                 ({"owner-after": "[]"}, "owner_readback_lost")]:
                with self.subTest(row=row, bodies=bodies):
                    value, served, cell = self.caller_mutation(row, bodies=bodies)
                    op = value["operations"][0]
                    cell_verdict = judge(op, cell["facts"], expect=cell["expect"], readback=value["operations"][1])
                    self.assertEqual(cell_verdict["code"], code)
                    recorded = {**BOUND, "row": row, "contractDigest": side["digest"](value)}
                    if code is None:
                        recorded = self.recorded_mutation_pass(row, value, cell)
                    else:
                        recorded.update(verdict="fail", code="side_door_cell_failed")
                    self.assertEqual(self.verify_mutation(row, value, served, cell, recorded),
                                     (recorded["verdict"], recorded["code"]))

    def test_caller_scoped_mutation_refuses_misbound_phases(self):
        cases = [
            ("principal", "foreign-operation", {"principal": "owner"}, "cell_order"),
            ("order", None, {}, "cell_order"),
            ("credential", "foreign-operation", {"credentialOrdinal": 1}, "cell_identity"),
            ("revision", "owner-after", {"grantRevision": 8}, "cell_binding"),
            ("mutation route", "foreign-operation", {"path": "/api/v1/forget"}, "cell_binding"),
            ("caller request", "foreign-impact", {"query": {"offset": 10}}, "cell_binding"),
            ("owner request", "owner-after", {"query": {"offset": 10}}, "cell_binding"),
            ("run", "foreign-operation", {"runId": OTHER}, "cell_other_run"),
            ("candidate", "foreign-operation", {"candidateSha": "b" * 40}, "cell_other_run"),
        ]
        for row in side["ROWS"]:
            for label, phase, change, expected in cases:
                with self.subTest(row=row, case=label):
                    value, served, cell = self.caller_mutation(row)
                    recorded = self.recorded_mutation_pass(row, value, cell)
                    if phase is None:
                        cell["facts"][2], cell["facts"][3] = cell["facts"][3], cell["facts"][2]
                    elif label in ("run", "candidate"):
                        next(item for item in cell["facts"] if item["phase"] == phase).update(change)
                    else:
                        value, served, cell = self.caller_mutation(row, changes={phase: change})
                    self.assertEqual(self.verify_mutation(row, value, served, cell, recorded), expected)

    def caller_mutation(self, row, legacy=False, bodies=None, changes=None):
        # Disposable response bodies and routes model the F-11 fixture, independently for each pair.
        owner, caller = {"BR-15": ("gogo", "product-b"), "BR-26": ("personal", "company")}[row]
        markers = {"marker": f"marker-{owner}", "objectId": f"object-{owner}", "foreignMarker": f"marker-{caller}"}
        expect = {**EXPECT, "objectId": markers["objectId"]}
        op = op_of("SD-08", method="DELETE", path="/api/v1/search/history", oracle="caller-scoped-list")
        readback = {**op, "id": "SD-history-read", "method": "GET"}
        value = {**complete_contract(), "scope": ["/api/v1/search"], "operations": [op, readback]}
        served = served_doc(value)
        owner_body = json.dumps([markers["marker"], markers["objectId"]])
        own_body = json.dumps([markers["foreignMarker"]])
        phases = [("owner-before", "owner", owner_body), ("foreign", "foreign", own_body)]
        if not legacy:
            phases += [("foreign-operation", "foreign", "{}"), ("foreign-impact", "foreign", "[]")]
        phases.append(("owner-after", "owner", owner_body))
        observed = []
        for phase, principal, body in phases:
            request = {} if legacy or phase == "foreign-operation" else {"method": "GET"}
            request.update(objectId=expect["objectId"], query={})
            request.update((changes or {}).get(phase, {}))
            response = (bodies or {}).get(phase, body)
            if response in markers:
                response = json.dumps([markers[response]])
            observed.append(side["observe"](op, {**raw(op, phase, principal, 200, response), **request}, markers, BOUND))
        return value, served, {"facts": observed, "expect": expect, "aclProof": None}

    def mutation_readback_cell(self, value):
        readback = value["operations"][1]
        own = json.dumps([MARKERS["foreignMarker"]])
        return {"facts": facts(readback, 200, own), "expect": EXPECT, "aclProof": None}

    def recorded_mutation_pass(self, row, value, cell):
        op, readback = value["operations"]
        mutation_verdict = {**BOUND, "id": op["id"], "opDigest": side["digest"](op),
                            "factsDigest": side["digest"](cell["facts"]), "verdict": "pass", "code": None}
        read_cell = self.mutation_readback_cell(value)
        read_verdict = judge(readback, read_cell["facts"])
        return {**BOUND, "row": row, "contractDigest": side["digest"](value), "verdict": "pass", "code": None,
                "openApiSha256": value["openApi"]["sha256"],
                "cellDigests": {op["id"]: side["digest"](mutation_verdict), readback["id"]: side["digest"](read_verdict)}}

    def verify_mutation(self, row, value, served, cell, recorded):
        directory = temp_dir(self)
        (directory / "acks").mkdir()
        path = directory / "journal"
        channel = cops.Channel(RUN, SHA, {}, path, directory / "acks")
        channel.open_row(row)
        channel.record("side-door-cell", row, {"opId": value["operations"][0]["id"], **cell})
        channel.record("side-door-cell", row, {"opId": value["operations"][1]["id"], **self.mutation_readback_cell(value)})
        channel.record("side-door-verdict", row, recorded)
        channel.close_row(row)
        channel.seal()
        try:
            verdict = side["verify_rows_from_journal"](path.read_text(), value, served, BOUND, rows=(row,))[row]
            return verdict["verdict"], verdict["code"]
        except side["Refused"] as error:
            return error.code

    def test_evidence_payload_must_match_its_digest_even_when_the_chain_is_rebuilt(self):
        records = [json.loads(line) for line in _row_journal().splitlines()]
        evidence = next(r for r in records if r["type"] == "evidence")
        evidence["payload"]["expect"]["countDelta"] = 9
        previous = cops.digest({"runId": RUN, "candidateSha": SHA, "protocol": cops.PROTOCOL_VERSION})
        lines = []
        for record in records:
            record = {k: v for k, v in record.items() if k != "digest"}
            record["prev"] = previous
            previous = cops.digest(record)
            lines.append(json.dumps({**record, "digest": previous}))
        self.assertEqual(produced(side["verify_rows_from_journal"], "\n".join(lines), *_row_journal_args()), "journal_evidence_shape")

    def test_rows_are_recomputed_from_journal_evidence_and_a_tampered_verdict_is_refused(self):
        value = complete_contract()
        raw_bytes = served_doc(value)
        cells = passing_cells(value)
        temp = temp_dir(self)
        (temp / "acks").mkdir()

        def journal(tamper):
            path = temp / f"j-{tamper}"
            channel = cops.Channel(RUN, SHA, {}, path, temp / "acks")
            for row in ("BR-15", "BR-26"):
                channel.open_row(row)
                for op_id, cell in cells.items():
                    channel.record("side-door-cell", row, {"opId": op_id, **cell})
                verdict = side["judge_row"](value, row, raw_bytes, cells, BOUND)
                channel.record("side-door-verdict", row, {**verdict, "verdict": "pass" if not tamper else "fail"})
                channel.close_row(row)
            channel.seal()
            return path.read_text()
        self.assertEqual(side["verify_rows_from_journal"](journal(False), value, raw_bytes, BOUND)["BR-26"]["verdict"], "pass")
        self.assertEqual(produced(side["verify_rows_from_journal"], journal(True), value, raw_bytes, BOUND), "journal_verdict_mismatch")


# ---------------------------------------------------------------- BR-16 JWT twin (Owner D-3)

def b64(raw_bytes):
    return base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode()


AUDIENCE = "pinned-audience"
SUB = "6f1c0e2a-1111-4222-8333-444455556666"
NOW = 1_795_400_000
HEADER = {"alg": "HS256", "typ": "JWT"}


def sign(key, header, claims):
    head = b64(json.dumps(header).encode())
    body = b64(json.dumps(claims).encode())
    return f"{head}.{body}." + b64(hmac.new(key.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest())


def issue(key, **claims):
    """A token shaped like the pinned strategy issues: HS256, sub/aud/pwd/exp, plus extra claims."""
    body = {"sub": SUB, "aud": [AUDIENCE], "pwd": "f" * 64, "tenant": "t-1", "scope": "brain:read",
            "grants": ["ds-1"], "level": 1, "exp": NOW + 3600, **claims}
    return sign(key, HEADER, body)


def claims_of(token):
    segment = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def fingerprint(_sub):
    return "f" * 64


class JwtTwin(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_hex(32)

    def pair(self, token=None, now=NOW):
        return jwt["make_pair"](token or issue(self.key), self.key, AUDIENCE, SUB, fingerprint, now)

    def test_d3_only_exp_changes_and_both_twins_are_resigned_with_the_test_key(self):
        token = issue(self.key)
        pair = self.pair(token)
        receipt = jwt["verify_pair"](token, pair, self.key, NOW, BOUND)
        self.assertEqual((receipt["changedClaims"], receipt["environment"]), (["exp"], ENV))
        original = claims_of(token)
        for slot in ("live", "expired"):
            twin = claims_of(pair[slot])
            self.assertTrue({k: v for k, v in twin.items() if k != "exp"} == {k: v for k, v in original.items() if k != "exp"},
                            "a claim other than exp changed")
            self.assertTrue(list(twin) == list(original), "claim order changed")
            self.assertTrue(pair[slot].split(".")[0] == token.split(".")[0], "header segment changed")
        self.assertEqual(claims_of(pair["live"])["exp"], NOW + 30)
        self.assertEqual(claims_of(pair["expired"])["exp"], NOW - 3600)
        self.assertFalse(pair["live"] == pair["expired"], "twins are identical")

    def test_f05_a_short_lived_input_makes_a_pair_its_own_verifier_accepts(self):
        token = issue(self.key, exp=NOW + 10)
        pair = self.pair(token)
        self.assertEqual(claims_of(pair["live"])["exp"], NOW + 10)
        self.assertEqual(jwt["verify_pair"](token, pair, self.key, NOW, BOUND)["liveTtlS"], 10)

    def test_f05_a_json_type_change_on_another_claim_is_refused(self):
        token = issue(self.key)
        pair = self.pair(token)
        retyped = sign(self.key, HEADER, {**claims_of(pair["live"]), "level": True})
        self.assertEqual(produced(jwt["verify_pair"], token, {**pair, "live": retyped}, self.key, NOW, BOUND), "pair_claims_changed")
        floated = sign(self.key, HEADER, {**claims_of(pair["live"]), "level": 1.0})
        self.assertEqual(produced(jwt["verify_pair"], token, {**pair, "live": floated}, self.key, NOW, BOUND), "pair_claims_changed")

    def test_expired_input_is_refused_before_any_token_exists(self):
        self.assertEqual(produced(jwt["verify_input"], issue(self.key, exp=NOW - 1), self.key, AUDIENCE, SUB, fingerprint, NOW),
                         "input_expired")

    def test_input_refusals(self):
        self.assertEqual(produced(self.pair, issue(self.key, sub="other")), "input_wrong_principal")
        self.assertEqual(produced(self.pair, issue(self.key, aud=["other"])), "input_wrong_audience")
        self.assertEqual(produced(self.pair, issue(self.key, pwd="0" * 64)), "input_password_binding")
        self.assertEqual(produced(self.pair, issue(secrets.token_hex(32))), "token_signature")
        self.assertEqual(produced(jwt["make_pair"], issue(self.key), "production-key", AUDIENCE, SUB, fingerprint, NOW),
                         "key_not_per_run_test_key")

    def test_password_fingerprint_follows_the_pinned_strategy(self):
        expected = hmac.new(self.key.encode(), b"$argon2id$stored", hashlib.sha256).hexdigest()
        self.assertTrue(jwt["password_fingerprint"](self.key, "$argon2id$stored") == expected, "fingerprint differs")

    def test_audience_comes_from_the_pinned_strategy_record(self):
        shipped = jwt["load_strategy_pin"]()
        self.assertEqual(shipped["state"], "audience-unpinned")
        self.assertEqual(produced(jwt["pinned_audience"], shipped), "audience_not_pinned")
        self.assertEqual(jwt["pinned_audience"]({**shipped, "state": "pinned", "audience": AUDIENCE}), AUDIENCE)

    def test_pair_mutations(self):
        token = issue(self.key)
        pair = self.pair(token)
        self.assertEqual(produced(jwt["verify_pair"], token, {"live": pair["live"], "expired": pair["live"]}, self.key, NOW, BOUND),
                         "expired_slot_not_expired")
        long_lived = self.pair(token, NOW + 600)["live"]
        self.assertEqual(produced(jwt["verify_pair"], token, {**pair, "live": long_lived}, self.key, NOW, BOUND), "live_slot_lifetime")
        other_key = secrets.token_hex(32)
        forged = jwt["make_pair"](issue(other_key), other_key, AUDIENCE, SUB, fingerprint, NOW)["expired"]
        self.assertEqual(produced(jwt["verify_pair"], token, {**pair, "expired": forged}, self.key, NOW, BOUND), "pair_signature")


SIDE_DOOR = ("GET", "/api/v1/datasets/{dataset_id}/graph", None)
REQUESTS = {"list": ("GET", "/api/v1/datasets", None), "search:CHUNKS": ("POST", "/api/v1/search", "CHUNKS"),
            "search:CHUNKS_LEXICAL": ("POST", "/api/v1/search", "CHUNKS_LEXICAL"), "side-door": SIDE_DOOR}


def surface(name, live=(200, True, 2), expired=(401, False, 0), request=None):
    method, route, mode = request or REQUESTS[name]
    base = {"method": method, "route": route, "mode": mode, "objectId": "ds-1",
            "payloadDigest": hashlib.sha256(name.encode()).hexdigest()}
    side_of = lambda value: {**base, "status": value[0], "markerFound": value[1], "hits": value[2]}  # noqa: E731
    return {**BOUND, "surface": name, **base, "live": side_of(live), "expired": side_of(expired)}


def revocation(**change):
    value = {**BOUND, "method": "GET", "route": "/api/v1/datasets/{dataset_id}/graph", "objectId": "ds-1",
             "tokenDigest": "c" * 64, "tokenExp": NOW + 600, "grantedAt": NOW, "revokedAt": NOW + 20,
             "granted": {"at": NOW + 10, "status": 200, "markerFound": True, "hits": 1},
             "revoked": {"at": NOW + 30, "status": 403, "markerFound": False, "hits": 0}}
    for key, item in change.items():
        if type(item) is dict:
            value[key] = {**value[key], **item}
        else:
            value[key] = item
    return value


def RECEIPT16():
    return {"row": "BR-16", "op": "jwt-fixture", "receiptDigest": "e" * 64}


def comparisons(**override):
    return [override.get(name, surface(name)) for name in jwt["SURFACES"]]


class JwtObservations(unittest.TestCase):
    def test_twins_on_four_distinct_requests_and_an_ordered_revoke_pass(self):
        verdict = jwt["judge_observations"](comparisons(), revocation(), BOUND)
        self.assertEqual((verdict["verdict"], verdict["environment"]), ("pass", ENV))

    def test_f04_every_surface_must_be_its_own_real_request(self):
        same = [surface(name, request=REQUESTS["list"]) for name in jwt["SURFACES"]]
        self.assertEqual(produced(jwt["judge_observations"], same, revocation(), BOUND), "br16_surface_request")
        not_side_door = surface("side-door", request=("GET", "/api/v1/datasets", None))
        self.assertEqual(produced(jwt["judge_observations"], comparisons(**{"side-door": not_side_door}), revocation(), BOUND),
                         "br16_surface_request")
        twin_payload = surface("search:CHUNKS_LEXICAL")
        twin_payload["payloadDigest"] = twin_payload["live"]["payloadDigest"] = twin_payload["expired"]["payloadDigest"] = \
            surface("search:CHUNKS")["payloadDigest"]
        self.assertEqual(produced(jwt["judge_observations"], comparisons(**{"search:CHUNKS_LEXICAL": twin_payload}), revocation(),
                                  BOUND), "br16_surface_request")
        wrong_mode = surface("search:CHUNKS", request=("POST", "/api/v1/search", "CHUNKS_LEXICAL"))
        self.assertEqual(produced(jwt["judge_observations"], comparisons(**{"search:CHUNKS": wrong_mode}), revocation(), BOUND),
                         "br16_surface_request")

    def test_f04_a_401_from_expiry_is_not_an_immediate_revoke(self):
        expired = revocation(tokenExp=NOW + 25)
        self.assertEqual(produced(jwt["judge_observations"], comparisons(), expired, BOUND), "br16_revocation_token")
        unordered = revocation(revokedAt=NOW + 5)
        self.assertEqual(produced(jwt["judge_observations"], comparisons(), unordered, BOUND), "br16_revocation_order")
        leaky = revocation(revoked={"hits": 2})
        self.assertEqual(jwt["judge_observations"](comparisons(), leaky, BOUND)["code"], "br16_revoked_token_reads")

    def test_f14_the_revocation_names_a_compared_surface_and_object_with_typed_fields(self):
        for name, change in (("route", {"route": "/health"}), ("method", {"method": None}), ("object", {"objectId": "other"}),
                             ("object type", {"objectId": None}), ("uncompared method", {"method": "DELETE"})):
            with self.subTest(name):
                self.assertEqual(produced(jwt["judge_observations"], comparisons(), revocation(**change), BOUND),
                                 "br16_revocation_surface")
        for name, change in (("status", {"revoked": {"status": "403"}}), ("marker", {"revoked": {"markerFound": 0}})):
            with self.subTest(name):
                self.assertEqual(produced(jwt["judge_observations"], comparisons(), revocation(**change), BOUND),
                                 "br16_revocation_shape")
        search = revocation(method="POST", route="/api/v1/search")
        self.assertEqual(jwt["judge_observations"](comparisons(), search, BOUND)["verdict"], "pass")

    def test_expired_twin_reading_data_fails_and_missing_live_positive_blocks(self):
        leak = surface("side-door", expired=(200, True, 1))
        self.assertEqual(jwt["judge_observations"](comparisons(**{"side-door": leak}), revocation(), BOUND)["code"],
                         "br16_expired_disclosed")
        dead = surface("search:CHUNKS", live=(200, False, 0))
        self.assertEqual(jwt["judge_observations"](comparisons(**{"search:CHUNKS": dead}), revocation(), BOUND)["code"],
                         "br16_live_positive_missing")

    def test_br16_is_recomputed_from_the_journal_and_a_token_never_enters_it(self):
        temp = temp_dir(self)
        (temp / "acks").mkdir()
        verdict = jwt["judge_observations"](comparisons(), revocation(), BOUND)

        def journal(recorded):
            path = temp / f"j{len(list(temp.iterdir()))}"
            channel = cops.Channel(RUN, SHA, {"jwt-fixture": RECEIPT16}, path, temp / "acks")
            channel.open_row("BR-16")
            channel.handle(json.dumps({"v": 1, "seq": 1, "row": "BR-16", "op": "jwt-fixture"}).encode())
            channel.record("br16-observations", "BR-16", {"comparisons": comparisons(), "revocation": revocation()})
            channel.record("br16-verdict", "BR-16", recorded)
            with self.assertRaises(Exception) as caught:
                channel.record("br16-verdict", "BR-16", {"note": issue(secrets.token_hex(32))})
            self.assertEqual(caught.exception.code, "evidence_carries_token")
            channel.close_row("BR-16")
            channel.seal()
            return path.read_text()
        self.assertEqual(jwt["verify_from_journal"](journal(verdict), BOUND)["verdict"], "pass")
        self.assertEqual(produced(jwt["verify_from_journal"], journal({**verdict, "verdict": "fail"}), BOUND), "journal_verdict_mismatch")


# ---------------------------------------------------------------- protected cleanup

class ProtectedCleanup(unittest.TestCase):
    def setUp(self):
        temp = temp_dir(self)
        self.root, self.inventory, self.now = temp / "scratch", temp / "inventory.jsonl", [1000.0]

    def make(self, bound=BOUND):
        return scratch["FixtureScratch"](self.root, self.inventory, bound, "BR-16", clock=lambda: self.now[0])

    def entries(self):
        return [json.loads(line) for line in self.inventory.read_text().splitlines()]

    def test_scratch_is_registered_first_private_and_purged_with_a_bound_receipt(self):
        box = self.make()
        self.assertEqual(self.entries()[0]["type"], "allocate")
        self.assertEqual(stat.S_IMODE(os.stat(box.path).st_mode), 0o700)
        request = box.put("request", "input", b"token-bytes")
        box.put("ack", "live", b"twin-bytes")
        self.assertEqual(stat.S_IMODE(os.stat(request).st_mode), 0o600)
        receipt = box.purge()
        self.assertEqual((receipt["verifiedEmpty"], receipt["residue"], receipt["environment"]), (True, [], ENV))
        self.assertFalse(box.path.exists())

    def test_f08_cleanup_receipts_differ_by_environment(self):
        first = self.make().purge()
        other = self.make(binder.binding(RUN, SHA, {**ENV, "host": "other"})).purge()
        self.assertEqual(first["path"], other["path"])
        self.assertNotEqual(first["digest"], other["digest"])
        self.assertEqual(other["environment"]["host"], "other")

    def test_f10_success_failure_and_cancel_all_purge_both_sides(self):
        for outcome, error in (("success", None), ("failure", RuntimeError), ("cancel", KeyboardInterrupt)):
            with self.subTest(outcome):
                self.setUp()
                try:
                    with self.make() as box:
                        box.put("request", "input", b"x")
                        box.put("ack", "live", b"y")
                        if error:
                            raise error()
                except (RuntimeError, KeyboardInterrupt):
                    pass
                self.assertEqual((box.receipt["outcome"], box.receipt["verifiedEmpty"]), (outcome, True))
                self.assertFalse(box.path.exists())

    def test_f10_after_the_ttl_nothing_is_readable_on_either_side(self):
        box = self.make()
        box.put("request", "input", b"x")
        box.put("ack", "live", b"y")
        self.now[0] += scratch["TTL_S"] + 1
        self.assertEqual(produced(box.take, "ack", "live"), "scratch_ttl_expired")
        self.assertFalse(box.path.exists())
        self.assertEqual(self.entries()[-1]["outcome"], "ttl")

    def test_f10_the_ttl_sweep_purges_a_row_that_stopped_before_purge(self):
        box = self.make()
        box.put("ack", "expired", b"y")
        self.assertEqual(scratch["expire"](self.inventory, clock=lambda: self.now[0]), [])
        self.now[0] += scratch["TTL_S"] + 1
        receipts = scratch["expire"](self.inventory, clock=lambda: self.now[0])
        self.assertEqual([(r["outcome"], r["verifiedEmpty"]) for r in receipts], [("ttl", True)])
        self.assertFalse(box.path.exists())

    def test_reconcile_purges_residue_and_quarantines_what_it_cannot(self):
        box = self.make()
        box.put("request", "input", b"x")
        self.assertEqual(scratch["reconcile"](self.inventory, clock=lambda: self.now[0])["clean"], True)
        self.assertFalse(box.path.exists())
        self.make().put("ack", "expired", b"x")

        def failing(path, inventory, clock, bound, outcome):
            raise OSError("busy")
        stuck = scratch["reconcile"](self.inventory, clock=lambda: self.now[0], purge=failing)
        self.assertEqual((stuck["clean"], stuck["quarantined"]), (False, [str(self.root / RUN / "BR-16")]))

    def test_a_token_fragment_in_any_evidence_text_is_refused(self):
        key = secrets.token_hex(32)
        token = issue(key)
        payload = token.split(".")[1]
        self.assertEqual(produced(scratch["scan_for_secrets"], {"control-ops.jsonl": "x" + payload}, [token, key]),
                         "secret_in_evidence:control-ops.jsonl")
        self.assertEqual(produced(scratch["scan_for_secrets"], {"control-ops.jsonl": "clean"}, [token, key]), "accepted")


# ---------------------------------------------------------------- trusted executors (A3S2-F-09)

def pinned():
    return {**jwt["load_strategy_pin"](), "state": "pinned", "audience": AUDIENCE}


class TrustedExecutors(unittest.TestCase):
    def setUp(self):
        temp = temp_dir(self)
        self.temp = temp
        (temp / "acks").mkdir()
        self.keys, self.principals = execs["RunKeys"](), execs["Principals"]()
        self.keys.generate(RUN)
        self.key = self.keys.key_for(RUN)
        self.stored = "$argon2id$v=19$stored-hash"
        self.principals.register(RUN, "BR-16", SUB, lambda: self.stored)
        self.box = scratch["FixtureScratch"](temp / "s", temp / "inv", BOUND, "BR-16")
        fp = jwt["password_fingerprint"](self.key, self.stored)
        self.box.put("request", "input", issue(self.key, exp=int(__import__("time").time()) + 600, pwd=fp).encode())

    def channel(self, executor, op="jwt-fixture", row="BR-16"):
        channel = cops.Channel(RUN, SHA, {op: executor}, self.temp / "j", self.temp / "acks")
        channel.open_row(row)
        return channel

    def request(self, seq=1, row="BR-16", op="jwt-fixture"):
        return json.dumps({"v": 1, "seq": seq, "row": row, "op": op}).encode()

    def test_v2_executors_are_refused_under_the_shipped_policy(self):
        self.assertEqual(produced(execs["build_v2_executors"], here / "contract-policy.json", BOUND, self.keys, self.principals,
                                  self.box, [], lambda: 1), "contract_v2_not_selected")

    def test_jwt_executor_uses_the_run_key_registered_principal_and_pinned_audience(self):
        executor = execs["jwt_fixture_executor"](BOUND, self.keys, self.principals, pinned(), self.box)
        self.assertEqual(self.channel(executor).handle(self.request()), "done")
        live = (self.box.path / "ack" / "live").read_text()
        self.assertTrue(claims_of(live)["sub"] == SUB, "live twin principal differs")
        journal = (self.temp / "j").read_text()
        scratch["scan_for_secrets"]({"journal": journal, "ack": (self.temp / "acks" / "1.json").read_text()},
                                    [live, (self.box.path / "ack" / "expired").read_text(), self.key])
        self.assertFalse((self.box.path / "request" / "input").exists(), "input left in scratch")

    def test_jwt_executor_fails_closed_without_audience_principal_or_matching_password(self):
        other_row = execs["Principals"]()
        other_row.register(RUN, "BR-18", SUB, lambda: self.stored)  # registered, but not for BR-16
        cases = {"audience": (self.principals, jwt["load_strategy_pin"]()), "principal": (other_row, pinned())}
        for name, (principals, pin) in cases.items():
            with self.subTest(name):
                executor = execs["jwt_fixture_executor"](BOUND, self.keys, principals, pin, self.box)
                channel = self.channel(executor)
                self.assertEqual(produced(channel.handle, self.request()), "executor_failed")
        self.stored = "$argon2id$changed"
        executor = execs["jwt_fixture_executor"](BOUND, self.keys, self.principals, pinned(), self.box)
        self.temp.joinpath("j").unlink()
        self.assertEqual(produced(self.channel(executor).handle, self.request()), "executor_failed")

    def test_an_empty_or_missing_executor_is_recorded_failed_not_done(self):
        self.assertEqual(produced(self.channel(lambda: None).handle, self.request()), "executor_receipt_invalid")
        self.temp.joinpath("j").unlink()
        channel = cops.Channel(RUN, SHA, {}, self.temp / "j", self.temp / "acks")
        channel.open_row("BR-16")
        self.assertEqual(produced(channel.handle, self.request()), "executor_failed")

    def test_run_keys_cannot_be_injected(self):
        self.assertFalse(hasattr(self.keys, "set") or hasattr(self.keys, "add"), "key registry accepts external keys")
        self.assertEqual(produced(self.keys.generate, RUN), "run_key_exists_or_invalid")

    def test_probe_executor_writes_bound_records_that_validate_against_the_sealed_journal(self):
        records, digests = [], iter(["b" * 64, "b" * 64])
        holder = {}
        executor = execs["br18_probe_executor"](BOUND, br18["load_manifest"](), lambda ordinal: next(digests), records,
                                                lambda: holder["channel"].pending_seq)
        channel = cops.Channel(RUN, SHA, {"probe": executor}, self.temp / "j", self.temp / "acks")
        holder["channel"] = channel
        channel.open_row("BR-18")
        channel.handle(self.request(1, "BR-18", "probe"))
        channel.handle(self.request(2, "BR-18", "probe"))
        channel.close_row("BR-18")
        channel.seal()
        result = br18["validate_probes"](records, br18["load_manifest"](), (self.temp / "j").read_text(), BOUND)
        self.assertTrue(result["storeUnchanged"])

    def test_an_unwired_store_reader_fails_the_probe(self):
        executor = execs["br18_probe_executor"](BOUND, br18["load_manifest"](), execs["not_wired"]("store_digest"), [], lambda: 1)
        self.assertEqual(produced(self.channel(executor, "probe", "BR-18").handle, self.request(1, "BR-18", "probe")),
                         "executor_failed")


class PerRowEnablement(unittest.TestCase):
    def test_probe_stays_dormant_for_br28_and_br32(self):
        for row, first in (("BR-28", "probe"), ("BR-32", "restart")):
            temp = temp_dir(self)
            (temp / "acks").mkdir()
            channel = cops.Channel(RUN, SHA, {"probe": lambda: None, "restart": lambda: None}, temp / "j", temp / "acks")
            channel.open_row(row)
            self.assertEqual(produced(channel.handle, json.dumps({"v": 1, "seq": 1, "row": row, "op": first}).encode()),
                             "operation_dormant")


# ---------------------------------------------------------------- BR-18 manifest, probes and oracle

def manifest():
    return br18["load_manifest"]()


DOCS = {doc["ordinal"]: doc for doc in br18["load_manifest"]()["documents"]}
REFS = {"1": "ref-a-shared", "2": "ref-b-shared", "3": "ref-a-control"}


def graph(*ordinals, entity=True, edges=True):
    nodes, links = [], []
    if entity:
        nodes.append({"id": "n-entity", "name": br18["load_manifest"]()["entity"]})
    for ordinal in ordinals:
        doc = DOCS[ordinal]
        nodes += [{"id": f"s{ordinal}", "name": doc["edgeSource"]}, {"id": f"t{ordinal}", "name": doc["edgeTarget"]}]
        if edges:
            links.append({"source": f"s{ordinal}", "target": f"t{ordinal}", "relation": "rel"})
    return {"status": 200, "body": json.dumps({"nodes": nodes, "edges": links})}


def hits(*ordinals):
    return json.dumps([{"ref": REFS[str(o)], "text": DOCS[o]["text"]} for o in ordinals])


def searches(pairs):
    return [{"mode": mode, "query": DOCS[query]["marker"], "status": 200, "body": body}
            for query, body in pairs for mode in ("CHUNKS", "CHUNKS_LEXICAL")]


def raw_views():
    return {
        "before": {"A": {"credential": 1, "dataset": 1, "graph": graph(1, 3), "search": searches([(1, hits(1))])},
                   "B": {"credential": 2, "dataset": 2, "graph": graph(2), "search": searches([(2, hits(2))])}},
        "after": {"A": {"credential": 1, "dataset": 1, "graph": graph(3, entity=False),
                        "search": searches([(2, "[]"), (1, "[]"), (3, hits(3))])},
                  "B": {"credential": 2, "dataset": 2, "graph": graph(2), "search": searches([(2, hits(2))])}},
        "aReadsB": {"status": 403, "body": "{}"}, "refs": dict(REFS)}


def probe_journal(starts=((1000, 2000), (5000, 6000)), outside=False, events=("before", "delete", "after"), late=(),
                  delete=None, observed=None):
    """`events` are journaled between the two probes and `late` after the second one."""
    observed = observed or br18["extract_facts"](manifest(), raw_views(), BOUND)

    def mark(channel, name):
        if name == "delete":
            channel.record("br18-delete", "BR-18", delete or DELETE)
        else:
            channel.record("br18-facts", "BR-18", {"phase": name, "factsDigest": br18["phase_digest"](observed, name)})
    temp = Path(tempfile.mkdtemp())
    (temp / "acks").mkdir()
    ticks = iter([500, starts[0][0], starts[0][1], starts[1][0], starts[1][1], 7000])
    channel = cops.Channel(RUN, SHA, {"probe": lambda: {"row": "BR-18", "op": "probe", "receiptDigest": "e" * 64}},
                           temp / "j", temp / "acks", clock=lambda: next(ticks))
    channel.open_row("BR-18")
    channel.handle(json.dumps({"v": 1, "seq": 1, "row": "BR-18", "op": "probe"}).encode())
    for name in events:
        mark(channel, name)
    if outside:
        channel.close_row("BR-18")
        channel.active = "BR-18"  # an op the row window does not cover, as a tampered control would leave
    channel.handle(json.dumps({"v": 1, "seq": 2, "row": "BR-18", "op": "probe"}).encode())
    channel.active = None if outside else channel.active
    if not outside:
        for name in late:
            mark(channel, name)
        channel.close_row("BR-18")
    channel.seal()
    text = (temp / "j").read_text()
    shutil.rmtree(temp)
    return text


def probes(b_after="b" * 64):
    base = {**BOUND, "row": "BR-18", "fixtures": [1, 2, 3]}
    return [{**base, "phase": "before", "seq": 1, "eventId": "ev-1", "intervalNs": [1100, 1900], "storeDigests": {"2": "b" * 64}},
            {**base, "phase": "after", "seq": 2, "eventId": "ev-2", "intervalNs": [5100, 5900], "storeDigests": {"2": b_after}}]


DELETE = {"eventId": "ev-delete", "atNs": 3000, "document": 1, "byOwnerOrdinal": 1}
FATE = {"fate": "absent", "evidence": "e" * 64}


def verdict_for(views=None, records=None, delete=DELETE, fate=FATE, journal=None):
    observed = br18["extract_facts"](manifest(), views or raw_views(), BOUND)
    result = br18["validate_probes"](records or probes(), manifest(), journal or probe_journal(), BOUND)
    return br18["judge_facts"](manifest(), observed, result, delete, fate, BOUND)


class Br18(unittest.TestCase):
    def test_manifest_pins_a_shared_entity_edges_and_an_independent_control_document(self):
        parts = br18["validate_manifest"](manifest())
        self.assertEqual((parts["A"], parts["B"], parts["control"]["ordinal"]), (1, 2, 3))

    def test_survival_in_b_and_no_exposure_in_a_pass_with_a_bound_verdict(self):
        verdict = verdict_for()
        self.assertEqual((verdict["verdict"], verdict["entityFateA"], verdict["environment"]), ("pass", "absent", ENV))

    def test_f06_a_failed_search_never_counts_as_absence(self):
        views = raw_views()
        for item in views["after"]["A"]["search"][:4]:
            item["status"] = 503
        self.assertEqual(verdict_for(views)["code"], "br18_response_not_success")
        malformed = raw_views()
        malformed["after"]["A"]["search"][0]["body"] = '{"unexpected":"shape"}'
        self.assertEqual(verdict_for(malformed)["code"], "br18_response_not_success")

    def test_f06_exposure_is_judged_by_verified_ref_and_real_edges(self):
        ref_only = raw_views()
        ref_only["after"]["A"]["search"][0]["body"] = json.dumps([{"ref": REFS["2"], "text": "no marker here"}])
        self.assertEqual(verdict_for(ref_only)["code"], "b_exposed_in_a")
        names_only = raw_views()
        names_only["before"]["B"]["graph"] = graph(2, edges=False)
        self.assertEqual(verdict_for(names_only)["code"], "br18_baseline_missing")

    def test_f07_probes_from_a_journal_with_any_plan_problem_are_refused(self):
        self.assertEqual(produced(verdict_for, journal=probe_journal(outside=True)), "br18_journal_plan")

    def test_f07_the_delete_must_fall_between_the_two_probes(self):
        self.assertEqual(produced(verdict_for, delete={**DELETE, "atNs": 1500}), "br18_delete_binding")
        self.assertEqual(produced(verdict_for, delete={**DELETE, "document": 2}), "br18_delete_binding")
        same = probes()
        same[1]["eventId"] = "ev-1"
        self.assertEqual(produced(verdict_for, records=same), "br18_probe_binding")

    def test_f15_the_delete_and_both_fact_extractions_are_journal_records_in_order(self):
        observed = br18["extract_facts"](manifest(), raw_views(), BOUND)

        def section_code(journal, delete=DELETE, facts=observed):
            verdict = br18["judge_facts"](manifest(), facts, br18["validate_probes"](probes(), manifest(), journal, BOUND),
                                          delete, FATE, BOUND)
            section = {"probes": probes(), "delete": delete, "facts": facts, "entityFate": FATE, "verdict": verdict}
            return produced(br18["validate_section"], section, manifest(), journal, BOUND)
        self.assertEqual(section_code(probe_journal()), "pass")
        # A delete event that exists only in the section, or differs from the journaled one.
        self.assertEqual(section_code(probe_journal(events=("before", "after"))), "br18_delete_not_journaled")
        self.assertEqual(section_code(probe_journal(), delete={**DELETE, "atNs": 3100}), "br18_delete_not_journaled")
        self.assertEqual(section_code(probe_journal(events=("before", "delete", "delete", "after"))), "br18_delete_not_journaled")
        # The section's clock value says "between"; the journal order says otherwise.
        self.assertEqual(section_code(probe_journal(events=("before",), late=("delete", "after"))), "br18_event_order")
        self.assertEqual(section_code(probe_journal(events=("delete", "before", "after"))), "br18_event_order")
        # Facts that are not the ones control journaled when it extracted them.
        swapped = raw_views()
        swapped["aReadsB"] = {"status": 404, "body": "{}"}
        other = br18["extract_facts"](manifest(), swapped, BOUND)
        self.assertEqual(section_code(probe_journal(), facts=other), "br18_facts_not_journaled")
        self.assertEqual(section_code(probe_journal(events=("delete", "after"))), "br18_facts_not_journaled")

    def test_store_change_survival_deletion_control_and_direct_read(self):
        self.assertEqual(verdict_for(records=probes("c" * 64))["code"], "b_store_changed")
        lost = raw_views()
        lost["after"]["B"]["search"] = searches([(2, "[]")])
        self.assertEqual(verdict_for(lost)["code"], "b_survival_lost")
        visible = raw_views()
        visible["after"]["A"]["graph"] = graph(1, 3, entity=False)
        self.assertEqual(verdict_for(visible)["code"], "a_deleted_document_visible")
        missing = raw_views()
        missing["after"]["A"]["graph"] = graph(entity=False)
        self.assertEqual(verdict_for(missing)["code"], "a_control_missing")
        direct = raw_views()
        direct["aReadsB"] = {"status": 200, "body": DOCS[2]["marker"]}
        self.assertEqual(verdict_for(direct)["code"], "a_reads_b")
        self.assertEqual(produced(verdict_for, fate={**FATE, "fate": "orphan"}), "br18_entity_fate")

    def test_the_partition_probe_section_is_recomputed_and_a_tampered_verdict_refused(self):
        journal = probe_journal()
        observed = br18["extract_facts"](manifest(), raw_views(), BOUND)
        verdict = verdict_for(journal=journal)
        section = {"probes": probes(), "delete": DELETE, "facts": observed, "entityFate": FATE, "verdict": verdict}
        self.assertEqual(br18["validate_section"](section, manifest(), journal, BOUND)["verdict"], "pass")
        self.assertEqual(produced(br18["validate_section"], {**section, "verdict": {**verdict, "verdict": "fail"}}, manifest(),
                                  journal, BOUND), "br18_verdict_mismatch")
        self.assertNotIn(DOCS[2]["marker"], json.dumps(observed))


class Binding(unittest.TestCase):
    def test_every_receipt_needs_run_attempt_candidate_and_environment(self):
        self.assertEqual(BOUND["attempt"], 1)
        self.assertEqual(produced(binder.binding, RUN, SHA, {**ENV, "kind": "mini"}), "invalid_environment_binding")
        self.assertEqual(produced(binder.binding, "run", SHA, ENV), "invalid_run_binding")
        other = binder.binding(RUN, SHA, {**ENV, "host": "elsewhere"})
        op = op_of()
        self.assertEqual(produced(side["judge_cell"], op, facts(op), EXPECT, other, None), "cell_other_run")


class PartitionProbeFile(unittest.TestCase):
    def test_partition_probe_json_carries_the_br18_section(self):
        v2 = runpy.run_path(str(here / "contract_v2.py"))
        value = {"version": 1, "runId": RUN, "candidateSha": SHA, "fixtures": [1, 2, 3], "eventId": "probe-1", "probeInterval": [1.0, 2.0],
                 "detectors": {d: {"verdict": "blocked", "code": "s8_pending"} for d in ("E1", "E2", "E3", "E4")}, "e5Ref": "b" * 64,
                 "br18": {"probes": [], "delete": {}, "facts": {}, "entityFate": {}, "verdict": {}}}
        self.assertEqual(produced(v2["validate_partition_probe"], value, RUN, SHA), "accepted")
        self.assertEqual(produced(v2["validate_partition_probe"], {**value, "br18": {"probes": []}}, RUN, SHA), "partition_probe_br18")


class Dormancy(unittest.TestCase):
    def test_shipped_policy_still_selects_legacy(self):
        self.assertEqual(cops.select_contract(here / "contract-policy.json"), "legacy")


# ---------------------------------------------------------------- one test per refusal or verdict code
# `Codes.test_<module>__<code>` asserts the case produces that code. The mutation sweep neutralises
# every line that emits the code in that module and requires this test to fail.

def contract_with(change):
    value = contract()
    change(value)
    return produced(side["validate_contract"], value)


def cell_with(op_id="SD-01", change=None, state="classified", proof=None, expect=EXPECT, **kw):
    op = op_of(op_id, state=state)
    observed = facts(op, **kw)
    if change:
        change(op, observed)
    return produced(side["judge_cell"], op, observed, expect, BOUND, proof)


def row_with(change=None, openapi=True, row="BR-15", extra=None):
    value = complete_contract()
    raw_bytes = served_doc(value, extra)
    cells = passing_cells(value)
    if change:
        change(value, cells)
    return produced(side["judge_row"], value, row, raw_bytes if openapi else None, cells, BOUND)


def served_case(doc, path_count=None, raw_bytes=None):
    raw_bytes = raw_bytes if raw_bytes is not None else json.dumps(doc).encode()
    value = contract()
    value["openApi"] = {"sha256": hashlib.sha256(raw_bytes).hexdigest(), "pathCount": path_count or len(doc["paths"])}
    return produced(side["check_served"], value, raw_bytes)


KEY = secrets.token_hex(32)


def pair_case(change):
    token = issue(KEY)
    pair = jwt["make_pair"](token, KEY, AUDIENCE, SUB, fingerprint, NOW)
    return produced(jwt["verify_pair"], token, change(token, pair), KEY, NOW, BOUND)


def input_case(token, key=KEY):
    return produced(jwt["make_pair"], token, key, AUDIENCE, SUB, fingerprint, NOW)


def br16_case(change=None, revoke=None):
    items = comparisons()
    if change:
        change(items)
    return produced(jwt["judge_observations"], items, revoke or revocation(), BOUND)


def scratch_case(action):
    temp = Path(tempfile.mkdtemp())
    clock = [1000.0]
    try:
        return produced(action, temp, clock)
    finally:
        os.system(f"chmod -R u+rwx '{temp}' 2>/dev/null")
        shutil.rmtree(temp, ignore_errors=True)


def manifest_case(change):
    value = manifest()
    change(value)
    return produced(br18["validate_manifest"], value)


def probe_case(change=None, journal=None):
    records = probes()
    if change:
        change(records)
    return produced(br18["validate_probes"], records, manifest(), journal or probe_journal(), BOUND)


def facts_case(change):
    views = raw_views()
    change(views)
    return produced(br18["extract_facts"], manifest(), views, BOUND)


def judge18_case(views_change=None, records=None, delete=DELETE, fate=FATE, facts_change=None):
    views = raw_views()
    if views_change:
        views_change(views)
    observed = br18["extract_facts"](manifest(), views, BOUND)
    if facts_change:
        facts_change(observed)
    result = br18["validate_probes"](records or probes(), manifest(), probe_journal(), BOUND)
    return produced(br18["judge_facts"], manifest(), observed, result, delete, fate, BOUND)


def _ops(value):
    return value["operations"]


def _set(target, **change):
    target.update(change)


def _bad_token_header():
    claims = claims_of(issue(KEY))
    return sign(KEY, {"alg": "HS512"}, claims)


AUDIT = {"kind": "provider-audit", "objectId": MARKERS["objectId"], "caller": 2, "decision": "deny", "auditDigest": "d" * 64}
CASES = {
    # side_door.py
    ("side_door", "side_door_contract_shape"): lambda: contract_with(lambda c: c.update(extra=1)),
    ("side_door", "side_door_openapi_pin"): lambda: contract_with(lambda c: c["openApi"].update(sha256="x")),
    ("side_door", "side_door_scope"): lambda: contract_with(lambda c: c.update(scope=[])),
    ("side_door", "side_door_inventory"): lambda: contract_with(lambda c: c.update(inventory="complete")),
    ("side_door", "side_door_operations"): lambda: contract_with(lambda c: c.update(operations=[])),
    ("side_door", "side_door_operation_shape"): lambda: contract_with(lambda c: _ops(c)[0].update(extra=1)),
    ("side_door", "side_door_out_of_scope"): lambda: contract_with(lambda c: _ops(c)[0].update(path="/api/v1/health")),
    ("side_door", "side_door_row_coverage"): lambda: contract_with(lambda c: _ops(c)[0].update(rows=["BR-26"])),
    ("side_door", "side_door_duplicate_operation"): lambda: contract_with(lambda c: _ops(c).append({**_ops(c)[0], "id": "SD-99"})),
    ("side_door", "side_door_method_invented"): lambda: contract_with(lambda c: _ops(c)[9].update(method="DELETE")),
    ("side_door", "side_door_unclassified_cell"): lambda: contract_with(lambda c: _ops(c)[0].update(oracle=None)),
    ("side_door", "side_door_foreign_success_targeted"): lambda: contract_with(lambda c: _ops(c)[0].update(foreign=[200])),
    ("side_door", "side_door_count_field_missing"): lambda: contract_with(
        lambda c: _ops(c)[2].update(state="classified", oracle="count", oracleField=None)),
    ("side_door", "openapi_digest_mismatch"): lambda: produced(side["check_served"], contract(), b"{}"),
    ("side_door", "openapi_unreadable"): lambda: served_case({"paths": {}}, 1, b"not json"),
    ("side_door", "openapi_path_count"): lambda: served_case({"paths": {"/api/v1/visualize": {"get": {}}}}, 5),
    ("side_door", "operation_unclassified"): lambda: served_case({"paths": {"/api/v1/datasets": {"get": {}}}})[0].split(":")[0],
    ("side_door", "operation_not_served"): lambda: served_case({"paths": {"/api/v1/other": {"get": {}}}})[0].split(":")[0],
    ("side_door", "operation_method_unprobed"): lambda: served_case({"paths": {"/api/v1/other": {"get": {}}}})[-1].split(":")[0],
    ("side_door", "cell_observation_shape"): lambda: cell_with(change=lambda op, o: o.pop()),
    ("side_door", "cell_expect_shape"): lambda: cell_with(expect={"objectId": MARKERS["objectId"]}),
    ("side_door", "cell_other_run"): lambda: cell_with(change=lambda op, o: o[1].update(runId=OTHER)),
    ("side_door", "cell_order"): lambda: cell_with(change=lambda op, o: o.reverse()),
    ("side_door", "cell_binding"): lambda: sorted({cell_with(change=lambda op, o, k=k, v=v: o[1].update({k: v}))
                                                   for k, v in (("method", "POST"), ("path", "/api/v1/visualize"), ("objectId", "x"),
                                                                ("grantRevision", 8), ("requestDigest", "f" * 64))}),
    ("side_door", "cell_identity"): lambda: cell_with(change=lambda op, o: o[0].update(credentialOrdinal=2)),
    ("side_door", "foreign_disclosure"): lambda: cell_with(foreign_body=MARKERS["objectId"]),
    ("side_door", "unexpected_5xx"): lambda: cell_with(foreign_status=502),
    ("side_door", "owner_positive_missing"): lambda: cell_with(owner_body="{}"),
    ("side_door", "foreign_positive_missing"): lambda: cell_with("SD-08", foreign_status=200, foreign_body="[]"),
    ("side_door", "ambiguous_409"): lambda: cell_with("SD-06", foreign_status=409),
    ("side_door", "foreign_status"): lambda: cell_with(foreign_status=404),
    ("side_door", "owner_readback_lost"): lambda: cell_with(after_body="{}"),
    ("side_door", "destructive_positive_missing"): lambda: cell_with(change=lambda op, o: (
        op.update(**{"class": "destructive"}), o.extend([{**o[1], "phase": "owner-operation", "principal": "owner",
                                                          "credentialOrdinal": 1, "status": 403},
                                                         {**o[0], "phase": "owner-impact", "markerFound": False,
                                                          "objectIdFound": False}]))),
    ("side_door", "destructive_no_effect"): lambda: cell_with(change=lambda op, o: (
        op.update(**{"class": "destructive"}), o.extend([{**o[1], "phase": "owner-operation", "principal": "owner",
                                                          "credentialOrdinal": 1, "status": 200},
                                                         {**o[0], "phase": "owner-impact"}]))),
    ("side_door", "row_has_no_cells"): lambda: row_with(row="BR-99"),
    ("side_door", "row_extra_cell"): lambda: row_with(lambda v, c: c.update({"SD-99": c["SD-01"]})),
    ("side_door", "side_door_cell_failed"): lambda: row_with(lambda v, c: c["SD-01"].update(facts=facts(op_of(), 404))),
    ("side_door", "served_openapi_not_captured"): lambda: row_with(openapi=False),
    ("side_door", "side_door_served_mismatch"): lambda: row_with(extra=[("/api/v1/sessions", "get")]),
    ("side_door", "side_door_inventory_incomplete"): lambda: row_with(lambda v, c: v.update(
        inventory="partial", unenumerated=[{"family": "x", "designPaths": []}])),
    ("side_door", "side_door_cell_unresolved"): lambda: row_with(lambda v, c: c.pop("SD-01")),
    ("side_door", "journal_verdict_mismatch"): lambda: produced(side["verify_rows_from_journal"], _row_journal(tamper=True),
                                                                *_row_journal_args()),
    ("side_door", "journal_duplicate_cell"): lambda: produced(side["verify_rows_from_journal"], _row_journal(duplicate="leak-first"),
                                                              *_row_journal_args()),
    ("side_door", "journal_plan_problem"): lambda: produced(side["verify_rows_from_journal"], _row_journal(problem=True),
                                                            *_row_journal_args()),
    # jwt_fixture.py
    ("jwt_fixture", "token_shape"): lambda: input_case("a.b"),
    ("jwt_fixture", "token_algorithm"): lambda: input_case(_bad_token_header()),
    ("jwt_fixture", "token_signature"): lambda: input_case(issue(secrets.token_hex(32))),
    ("jwt_fixture", "input_claims_missing"): lambda: sorted({input_case(sign(KEY, HEADER, {k: v for k, v in claims_of(issue(KEY)).items()
                                                                                            if k != drop}))
                                                             for drop in ("sub", "aud", "pwd", "exp")} | {input_case(issue(KEY, exp=True))}),
    ("jwt_fixture", "input_wrong_principal"): lambda: input_case(issue(KEY, sub="other")),
    ("jwt_fixture", "input_wrong_audience"): lambda: input_case(issue(KEY, aud="other")),
    ("jwt_fixture", "input_expired"): lambda: produced(jwt["verify_input"], issue(KEY, exp=NOW + 1), KEY, AUDIENCE, SUB, fingerprint, NOW),
    ("jwt_fixture", "input_password_binding"): lambda: input_case(issue(KEY, pwd="0" * 64)),
    ("jwt_fixture", "key_not_per_run_test_key"): lambda: input_case(issue(KEY), KEY.upper()),
    ("jwt_fixture", "strategy_pin_shape"): lambda: _pin_case({"state": "pinned", "audience": None}),
    ("jwt_fixture", "audience_not_pinned"): lambda: produced(jwt["pinned_audience"], jwt["load_strategy_pin"]()),
    ("jwt_fixture", "invalid_run_binding"): lambda: produced(jwt["verify_pair"], issue(KEY), {}, KEY, NOW, {**BOUND, "runId": "x"}),
    ("jwt_fixture", "pair_shape"): lambda: pair_case(lambda token, pair: {"live": pair["live"]}),
    ("jwt_fixture", "pair_signature"): lambda: pair_case(lambda token, pair: {**pair, "live": pair["live"][:-2] + "AA"}),
    ("jwt_fixture", "pair_header_changed"): lambda: pair_case(lambda token, pair: {**pair, "live": sign(KEY, {"alg": "HS256"},
                                                                                                        claims_of(pair["live"]))}),
    ("jwt_fixture", "pair_claims_changed"): lambda: pair_case(lambda token, pair: {**pair, "live": sign(
        KEY, HEADER, {**claims_of(pair["live"]), "level": True})}),
    ("jwt_fixture", "expired_slot_not_expired"): lambda: pair_case(lambda token, pair: {**pair, "expired": pair["live"]}),
    ("jwt_fixture", "live_slot_lifetime"): lambda: pair_case(lambda token, pair: {**pair, "live": sign(
        KEY, HEADER, {**claims_of(pair["live"]), "exp": NOW + 600})}),
    ("jwt_fixture", "br16_surfaces"): lambda: br16_case(lambda c: c.pop()),
    ("jwt_fixture", "br16_observation_shape"): lambda: br16_case(lambda c: c[0].update(extra=1)),
    ("jwt_fixture", "br16_other_run"): lambda: br16_case(lambda c: c[0].update(runId=OTHER)),
    ("jwt_fixture", "br16_surface_request"): lambda: br16_case(lambda c: c[1].update(mode="CHUNKS_LEXICAL")),
    ("jwt_fixture", "br16_not_same_request"): lambda: br16_case(lambda c: c[0]["expired"].update(objectId="other")),
    ("jwt_fixture", "br16_live_positive_missing"): lambda: br16_case(lambda c: c[1]["live"].update(hits=0)),
    ("jwt_fixture", "unexpected_5xx"): lambda: br16_case(lambda c: c[2]["expired"].update(status=503)),
    ("jwt_fixture", "br16_expired_disclosed"): lambda: br16_case(lambda c: c[3]["expired"].update(hits=1)),
    ("jwt_fixture", "br16_expired_status"): lambda: br16_case(lambda c: c[3]["expired"].update(status=403)),
    ("jwt_fixture", "br16_revocation_shape"): lambda: br16_case(revoke={k: v for k, v in revocation().items() if k != "granted"}),
    ("jwt_fixture", "br16_revocation_order"): lambda: br16_case(revoke=revocation(revokedAt=NOW + 40)),
    ("jwt_fixture", "br16_revocation_token"): lambda: br16_case(revoke=revocation(tokenExp=NOW + 30)),
    ("jwt_fixture", "br16_revocation_surface"): lambda: br16_case(revoke=revocation(route="/health")),
    ("jwt_fixture", "br16_revoke_positive_missing"): lambda: br16_case(revoke=revocation(granted={"markerFound": False})),
    ("jwt_fixture", "br16_revoked_token_reads"): lambda: br16_case(revoke=revocation(revoked={"status": 200, "markerFound": True})),
    ("jwt_fixture", "journal_evidence_missing"): lambda: produced(jwt["verify_from_journal"], _br16_journal(observations=False), BOUND),
    ("jwt_fixture", "journal_verdict_mismatch"): lambda: produced(jwt["verify_from_journal"], _br16_journal(tamper=True), BOUND),
    ("jwt_fixture", "journal_plan_problem"): lambda: produced(jwt["verify_from_journal"], _br16_journal(problem=True), BOUND),
    # fixture_scratch.py
    ("fixture_scratch", "scratch_binding"): lambda: scratch_case(
        lambda temp, clock: scratch["FixtureScratch"](temp / "s", temp / "inv", {**BOUND, "environment": {}}, "BR-16")),
    ("fixture_scratch", "scratch_entry"): lambda: scratch_case(
        lambda temp, clock: scratch["FixtureScratch"](temp / "s", temp / "inv", BOUND, "BR-16").put("journal", "x", b"x")),
    ("fixture_scratch", "scratch_ttl_expired"): lambda: scratch_case(lambda temp, clock: (
        lambda box: (clock.__setitem__(0, 1000.0 + scratch["TTL_S"] + 1), box.take("ack", "x")))(
        _filled(scratch["FixtureScratch"](temp / "s", temp / "inv", BOUND, "BR-16", clock=lambda: clock[0])))),
    ("fixture_scratch", "scratch_not_registered"): lambda: scratch_case(lambda temp, clock: (
        lambda box: ((temp / "inv").unlink(), box.put("ack", "y", b"x")))(
        scratch["FixtureScratch"](temp / "s", temp / "inv", BOUND, "BR-16"))),
    ("fixture_scratch", "secret_in_evidence"): lambda: produced(scratch["scan_for_secrets"], {"log": "k=" + KEY}, [KEY]).split(":")[0],
    # br18.py
    ("br18", "br18_manifest_shape"): lambda: manifest_case(lambda m: m.update(corpus="real")),
    ("br18", "br18_manifest_owners"): lambda: manifest_case(lambda m: m["datasets"][1].update(ownerOrdinal=1)),
    ("br18", "br18_manifest_documents"): lambda: manifest_case(lambda m: m["documents"][2].update(dataset=2)),
    ("br18", "br18_manifest_markers"): lambda: manifest_case(lambda m: m["documents"][2].update(marker=DOCS[1]["marker"])),
    ("br18", "br18_manifest_entity"): lambda: manifest_case(lambda m: m["documents"][0].update(text=DOCS[1]["text"].replace(m["entity"], "X"))),
    ("br18", "br18_manifest_control_not_independent"): lambda: manifest_case(
        lambda m: m["documents"][2].update(text=DOCS[3]["text"] + " " + DOCS[2]["marker"])),
    ("br18", "br18_manifest_edges"): lambda: sorted({manifest_case(lambda m: m["documents"][2].update(text=DOCS[3]["text"] + " Tessaly Cove")),
                                                     manifest_case(lambda m: m["documents"][2].update(edgeSource="Nobody Here"))}),
    ("br18", "br18_manifest_delete"): lambda: manifest_case(lambda m: m["delete"].update(document=2)),
    ("br18", "br18_journal_plan"): lambda: probe_case(journal=probe_journal(outside=True)),
    ("br18", "br18_probe_count"): lambda: probe_case(lambda r: r.pop()),
    ("br18", "br18_probe_shape"): lambda: probe_case(lambda r: r[0].update(extra=1)),
    ("br18", "br18_probe_other_run"): lambda: probe_case(lambda r: r[1].update(environment={**ENV, "host": "other"})),
    ("br18", "br18_probe_binding"): lambda: sorted({probe_case(lambda r: r[1].update(seq=1)), probe_case(lambda r: r[1].update(eventId="ev-1"))}),
    ("br18", "br18_probe_outside_op"): lambda: probe_case(lambda r: r[0].update(intervalNs=[900, 1900])),
    ("br18", "br18_probe_fixtures"): lambda: probe_case(lambda r: r[0].update(fixtures=[1, 2])),
    ("br18", "br18_probe_store_digest"): lambda: probe_case(lambda r: r[0].update(storeDigests={"1": "b" * 64})),
    ("br18", "br18_observation_shape"): lambda: facts_case(lambda v: v.pop("aReadsB")),
    ("br18", "br18_wrong_principal"): lambda: facts_case(lambda v: v["before"]["B"].update(dataset=1)),
    ("br18", "br18_search_missing"): lambda: facts_case(lambda v: v["after"]["A"]["search"].pop()),
    ("br18", "br18_other_run"): lambda: judge18_case(facts_change=lambda f: f.update(runId=OTHER)),
    ("br18", "br18_delete_binding"): lambda: judge18_case(delete={**DELETE, "atNs": 6500}),
    ("br18", "br18_response_not_success"): lambda: judge18_case(lambda v: v["after"]["A"]["search"][0].update(status=503)),
    ("br18", "shared_entity_not_extracted"): lambda: judge18_case(lambda v: v["before"]["B"].update(graph=graph(entity=False))),
    ("br18", "br18_baseline_missing"): lambda: judge18_case(lambda v: v["before"]["A"].update(graph=graph(1, 3, edges=False))),
    ("br18", "b_store_changed"): lambda: judge18_case(records=probes("c" * 64)),
    ("br18", "b_survival_lost"): lambda: judge18_case(lambda v: v["after"]["B"].update(graph=graph(2, edges=False))),
    ("br18", "b_exposed_in_a"): lambda: judge18_case(lambda v: v["after"]["A"].update(graph=graph(2, 3, entity=False))),
    ("br18", "a_deleted_document_visible"): lambda: judge18_case(lambda v: v["after"]["A"]["search"][2].update(body=hits(1))),
    ("br18", "a_control_missing"): lambda: judge18_case(lambda v: v["after"]["A"]["search"][4].update(body="[]")),
    ("br18", "a_reads_b"): lambda: judge18_case(lambda v: v["aReadsB"].update(status=200)),
    ("br18", "br18_entity_fate"): lambda: judge18_case(fate={**FATE, "evidence": "nope"}),
    ("br18", "br18_section_shape"): lambda: produced(br18["validate_section"], {}, manifest(), probe_journal(), BOUND),
    ("br18", "br18_verdict_mismatch"): lambda: _section_case(),
    ("br18", "br18_delete_not_journaled"): lambda: _section_case(journal=probe_journal(events=("before", "after")), tamper=False),
    ("br18", "br18_facts_not_journaled"): lambda: _section_case(journal=probe_journal(events=("delete", "after")), tamper=False),
    ("br18", "br18_event_order"): lambda: _section_case(journal=probe_journal(events=("before",), late=("delete", "after")),
                                                        tamper=False),
}


def _filled(box):
    box.put("ack", "x", b"x")
    return box


def _pin_case(change):
    path = Path(tempfile.mkdtemp()) / "pin.json"
    path.write_text(json.dumps({**jwt["load_strategy_pin"](), **change}))
    try:
        return produced(jwt["load_strategy_pin"], path)
    finally:
        shutil.rmtree(path.parent)


def _row_journal_args():
    value = complete_contract()
    return value, served_doc(value), BOUND


def _row_journal(tamper=False, problem=False, duplicate=None):
    value, raw_bytes, _ = _row_journal_args()
    cells = passing_cells(value)
    first = value["operations"][0]
    leak = {"opId": first["id"], "facts": facts(first, 200, f'{{"nodes":["{MARKERS["marker"]}"]}}'), "expect": EXPECT,
            "aclProof": None}
    temp = Path(tempfile.mkdtemp())
    (temp / "acks").mkdir()
    channel = cops.Channel(RUN, SHA, {}, temp / "j", temp / "acks")
    for row in ("BR-15", "BR-26"):
        channel.open_row(row)
        if duplicate == "leak-first":
            channel.record("side-door-cell", row, leak)
        for op_id, cell in cells.items():
            channel.record("side-door-cell", row, {"opId": op_id, **cell})
        if duplicate == "leak-last":
            channel.record("side-door-cell", row, leak)
        verdict = side["judge_row"](value, row, raw_bytes, cells, BOUND)
        channel.record("side-door-verdict", row, {**verdict, "verdict": "fail"} if tamper else verdict)
        channel.close_row(row)
    if problem:
        channel.open_row("BR-24")  # opened and never closed: a plan problem
    channel.seal()
    text = (temp / "j").read_text()
    shutil.rmtree(temp)
    return text


def _br16_journal(tamper=False, problem=False, observations=True):
    temp = Path(tempfile.mkdtemp())
    (temp / "acks").mkdir()
    channel = cops.Channel(RUN, SHA, {"jwt-fixture": RECEIPT16}, temp / "j", temp / "acks")
    channel.open_row("BR-16")
    channel.handle(json.dumps({"v": 1, "seq": 1, "row": "BR-16", "op": "jwt-fixture"}).encode())
    verdict = jwt["judge_observations"](comparisons(), revocation(), BOUND)
    if observations:
        channel.record("br16-observations", "BR-16", {"comparisons": comparisons(), "revocation": revocation()})
    channel.record("br16-verdict", "BR-16", {**verdict, "verdict": "fail"} if tamper else verdict)
    channel.close_row("BR-16")
    if problem:
        channel.open_row("BR-24")
    channel.seal()
    text = (temp / "j").read_text()
    shutil.rmtree(temp)
    return text


def _section_case(journal=None, tamper=True):
    journal = journal or probe_journal()
    observed = br18["extract_facts"](manifest(), raw_views(), BOUND)
    verdict = verdict_for(journal=journal)
    section = {"probes": probes(), "delete": DELETE, "facts": observed, "entityFate": FATE,
               "verdict": {**verdict, "verdict": "fail"} if tamper else verdict}
    return produced(br18["validate_section"], section, manifest(), journal, BOUND)


class Codes(unittest.TestCase):
    pass


for (_module, _code), _case in CASES.items():
    def _test(self, case=_case, expected=_code):
        got = case()
        got = got[0] if type(got) is list and len(got) == 1 else got
        self.assertTrue(got == expected, f"expected {expected}, got {got if type(got) is str else 'several codes'}")
    setattr(Codes, f"test_{_module}__{_code}", _test)


if __name__ == "__main__":
    unittest.main()
