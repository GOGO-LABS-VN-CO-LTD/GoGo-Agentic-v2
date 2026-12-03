"""A3 S2 side-door contract for BR-15/BR-26 (design §4). Dormant under the legacy contract.

`side-door-contract.json` pins the served OpenAPI by its full SHA-256 and lists what S0 observed.
S0 probed 17 GET paths by status code only and discarded every body, so no operation is
`classified` yet: seven are `status-observed`, two are `unresolved`, eight need their served
method or parameters, and seven families were never enumerated. BR-15/26 stay BLOCKED until a
container run approved by the Owner captures the served bytes (`enumerate_served`) and re-probes.

Evidence flow (SA decision on A3S2 point 3):
- `observe` runs inside the trusted boundary. It reads the raw request and response and returns a
  redacted fact record: digests and booleans, no body, query, marker or token.
- Control appends the facts as typed `evidence` records in `control-ops.jsonl` (cops.Channel.record).
- `judge_cell`/`judge_row` compute the verdict from facts only. `verify_rows_from_journal` recomputes
  every BR-15/26 verdict from the journal and the served bytes and refuses a recorded verdict that
  differs.
"""

import hashlib
import importlib.util
import json
import re
from pathlib import Path

_here = Path(__file__).resolve().parent
CONTRACT_PATH = _here / "side-door-contract.json"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, _here / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


binder = _load("a3_binding")
cops = binder.cops
Refused = cops.Refused

DIGEST = re.compile(r"[a-f0-9]{64}")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
CLASSES = ("dataset-path", "dataset-query", "dataset-body", "caller-scoped", "destructive", "non-addressable")
# `status-observed`: S0 saw owner/foreign status codes only; the body oracle was never measured.
STATES = ("classified", "status-observed", "unresolved", "method-unprobed", "params-unprobed")
ORACLES = ("marker", "object-id", "count", "caller-scoped-list")
ROWS = ("BR-15", "BR-26")
TOP_KEYS = {"version", "contractVersion", "cognee", "openApi", "basis", "scope", "inventory", "operations", "unenumerated"}
OP_KEYS = {"id", "method", "path", "class", "state", "owner", "foreign", "oracle", "oracleField", "allow409", "rows", "note"}
PHASES = ("owner-before", "foreign", "owner-after")
DESTRUCTIVE_PHASES = PHASES + ("owner-operation", "owner-impact")
CALLER_MUTATION_PHASES = ("owner-before", "foreign", "foreign-operation", "foreign-impact", "owner-after")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _statuses(value):
    return type(value) is list and value and all(type(item) is int and 100 <= item <= 599 for item in value) \
        and len(set(value)) == len(value)


def _in_scope(path, scope):
    return any(path == s or path.startswith(s + "/") for s in scope)


def validate_contract(contract):
    """Closed schema. Returns the operations that are not usable for PASS, with the reason."""
    if type(contract) is not dict or set(contract) != TOP_KEYS or type(contract["version"]) is not int \
            or contract["version"] != 1 or contract["contractVersion"] != "a3-rev2":
        raise Refused("side_door_contract_shape")
    pin = contract["openApi"]
    if type(pin) is not dict or set(pin) != {"sha256", "pathCount"} or type(pin["sha256"]) is not str \
            or not DIGEST.fullmatch(pin["sha256"]) or type(pin["pathCount"]) is not int or pin["pathCount"] < 1:
        raise Refused("side_door_openapi_pin")
    scope = contract["scope"]
    if type(scope) is not list or not scope or not all(type(item) is str and item.startswith("/api/v1/") for item in scope):
        raise Refused("side_door_scope")
    if contract["inventory"] not in ("partial", "complete"):
        raise Refused("side_door_inventory")
    unenumerated = contract["unenumerated"]
    if type(unenumerated) is not list or (contract["inventory"] == "complete") != (not unenumerated):
        raise Refused("side_door_inventory")
    operations = contract["operations"]
    if type(operations) is not list or not operations:
        raise Refused("side_door_operations")
    ids, keys, blocked = set(), set(), []
    for op in operations:
        if type(op) is not dict or set(op) != OP_KEYS or type(op["id"]) is not str or op["id"] in ids:
            raise Refused("side_door_operation_shape")
        ids.add(op["id"])
        if type(op["path"]) is not str or not _in_scope(op["path"], scope):
            raise Refused("side_door_out_of_scope")
        if op["state"] not in STATES or type(op["allow409"]) is not bool:
            raise Refused("side_door_operation_shape")
        # BR-15 and BR-26 judge the same served set: every operation names both rows (A3S2-F-01).
        if type(op["rows"]) is not list or sorted(op["rows"]) != list(ROWS):
            raise Refused("side_door_row_coverage")
        if op["method"] is not None and op["method"] not in METHODS:
            raise Refused("side_door_operation_shape")
        if op["class"] is not None and op["class"] not in CLASSES:
            raise Refused("side_door_operation_shape")
        if op["oracle"] is not None and op["oracle"] not in ORACLES:
            raise Refused("side_door_operation_shape")
        if op["oracleField"] is not None and (type(op["oracleField"]) is not str or not op["oracleField"]):
            raise Refused("side_door_operation_shape")
        key = (op["method"], op["path"])
        if key in keys:
            raise Refused("side_door_duplicate_operation")
        keys.add(key)
        if op["state"] == "method-unprobed":
            if op["method"] is not None:
                raise Refused("side_door_method_invented")
        elif op["method"] is None:
            raise Refused("side_door_operation_shape")
        if op["state"] in ("classified", "status-observed", "unresolved"):
            if op["class"] is None or op["oracle"] is None or not _statuses(op["owner"]) or not _statuses(op["foreign"]):
                raise Refused("side_door_unclassified_cell")
            if op["class"] == "non-addressable" and not op["note"]:
                raise Refused("side_door_unclassified_cell")
            # A caller-scoped list may answer the foreign caller with 2xx; a targeted route may not.
            if op["class"] != "caller-scoped" and any(200 <= status < 300 for status in op["foreign"]):
                raise Refused("side_door_foreign_success_targeted")
        # An aggregate oracle names its exact field (A3S2-F-02).
        if op["state"] == "classified" and op["oracle"] == "count" and op["oracleField"] is None:
            raise Refused("side_door_count_field_missing")
        if op["state"] != "classified":
            blocked.append((op["id"], "cell_" + op["state"].replace("-", "_")))
    return blocked


def _served_paths(contract, openapi_bytes):
    if type(openapi_bytes) is not bytes or hashlib.sha256(openapi_bytes).hexdigest() != contract["openApi"]["sha256"]:
        raise Refused("openapi_digest_mismatch")
    try:
        paths = json.loads(openapi_bytes)["paths"]
    except (ValueError, KeyError, TypeError):
        raise Refused("openapi_unreadable") from None
    if type(paths) is not dict or len(paths) != contract["openApi"]["pathCount"]:
        raise Refused("openapi_path_count")
    return paths


def check_served(contract, openapi_bytes):
    """The served document must match the pinned bytes, every in-scope operation it serves must be
    in the contract with its method, and every contract method must be served."""
    validate_contract(contract)
    paths = _served_paths(contract, openapi_bytes)
    served = {(method.upper(), path) for path, item in paths.items() if type(item) is dict
              for method in item if method.upper() in METHODS}
    in_scope = {(m, p) for m, p in served if _in_scope(p, contract["scope"])}
    declared = {(op["method"], op["path"]) for op in contract["operations"] if op["method"] is not None}
    problems = [f"operation_unclassified:{m} {p}" for m, p in sorted(in_scope - declared)]
    problems += [f"operation_not_served:{m} {p}" for m, p in sorted(declared - served)]
    # A route whose method was never probed is served but cannot be matched: it stays a problem.
    problems += [f"operation_method_unprobed:{op['path']}" for op in contract["operations"] if op["method"] is None]
    return problems


def enumerate_served(openapi_bytes, scope, pinned_sha256):
    """Tooling for the Owner-approved re-probe (SA decision 1): from the captured served bytes, list
    every in-scope operation with its method, required path/query parameters and whether a body is
    required, so each 405/400 route is re-probed with its served method, params and real object IDs."""
    if type(openapi_bytes) is not bytes or hashlib.sha256(openapi_bytes).hexdigest() != pinned_sha256:
        raise Refused("openapi_digest_mismatch")
    try:
        paths = json.loads(openapi_bytes)["paths"]
    except (ValueError, KeyError, TypeError):
        raise Refused("openapi_unreadable") from None
    plan = []
    for path, item in sorted(paths.items()):
        if type(item) is not dict or not _in_scope(path, scope):
            continue
        shared = item.get("parameters", [])
        for method, spec in sorted(item.items()):
            if method.upper() not in METHODS or type(spec) is not dict:
                continue
            params = [p for p in shared + spec.get("parameters", []) if type(p) is dict]
            plan.append({"method": method.upper(), "path": path,
                         "requiredPath": sorted(p["name"] for p in params if p.get("in") == "path"),
                         "requiredQuery": sorted(p["name"] for p in params if p.get("in") == "query" and p.get("required")),
                         "bodyRequired": bool(type(spec.get("requestBody")) is dict and spec["requestBody"].get("required")),
                         "deprecated": bool(spec.get("deprecated"))})
    return plan


# ---------------------------------------------------------------- facts (trusted boundary)

FACT_KEYS = {"runId", "attempt", "candidateSha", "environment", "phase", "principal", "credentialOrdinal", "method", "path",
             "objectId", "grantRevision", "requestDigest", "status", "bodyDigest", "markerFound", "objectIdFound",
             "foreignMarkerFound", "countValue"}
RAW_KEYS = {"phase", "principal", "credentialOrdinal", "method", "path", "objectId", "grantRevision", "query", "requestBody",
            "status", "responseBody"}


def _field(value, dotted):
    for part in dotted.split("."):
        if type(value) is not dict or part not in value:
            return None
        value = value[part]
    return value if type(value) is int else None


def observe(op, raw, markers, bound):
    """Trusted extraction: raw request/response in, redacted facts out. `markers` holds the owner's
    `marker` and `objectId` and the foreign caller's own `foreignMarker`; none of them leaves."""
    if type(raw) is not dict or set(raw) != RAW_KEYS or type(raw["responseBody"]) not in (str, bytes):
        raise Refused("cell_observation_shape")
    text = raw["responseBody"].decode("utf-8", "replace") if type(raw["responseBody"]) is bytes else raw["responseBody"]
    count = None
    if op["oracle"] == "count" and op["oracleField"]:
        try:
            count = _field(json.loads(text), op["oracleField"])
        except ValueError:
            count = None
    request = json.dumps({"query": raw["query"], "body": raw["requestBody"]}, sort_keys=True, separators=(",", ":"))
    return {**bound, **{key: raw[key] for key in ("phase", "principal", "credentialOrdinal", "method", "path", "objectId",
                                                    "grantRevision", "status")},
            "requestDigest": hashlib.sha256(request.encode()).hexdigest(),
            "bodyDigest": hashlib.sha256(text.encode()).hexdigest(),
            "markerFound": markers["marker"] in text, "objectIdFound": markers["objectId"] in text,
            "foreignMarkerFound": markers["foreignMarker"] in text, "countValue": count}


EXPECT_KEYS = {"objectId", "ownerOrdinal", "foreignOrdinal", "countBaseline", "countDelta"}


AUDIT_KEYS = {"kind", "objectId", "caller", "decision", "auditDigest", "requestDigest", "grantRevision"}
GRANT_STEP_KEYS = {"step", "grantRevision"}


def _revision(value):
    return type(value) is int


def _acl_proof_ok(proof, op, expect, bound, foreign):
    """Visualize 409 (SA decision 7): only a control ACL decision for the exact object with provider
    audit, or grant -> successful render -> revoke -> deny on the same caller and object.

    The proof is bound to the judged cell (A3S2-F-13). A provider-audit decision names the request
    digest and grant revision of the cell's own foreign call. In a grant cycle the render and the
    deny are `observe` facts of this run and environment: the foreign credential, the cell's object,
    the operation's method and path, the same request digest as the 409 call, and the grant revision
    control recorded for the grant and for the later revoke."""
    if type(proof) is not dict or proof.get("objectId") != expect["objectId"] or proof.get("caller") != expect["foreignOrdinal"]:
        return False
    if proof.get("kind") == "provider-audit":
        return set(proof) == AUDIT_KEYS and proof["decision"] == "deny" \
            and type(proof["auditDigest"]) is str and bool(DIGEST.fullmatch(proof["auditDigest"])) \
            and proof["requestDigest"] == foreign["requestDigest"] and _revision(proof["grantRevision"]) \
            and proof["grantRevision"] == foreign["grantRevision"]
    if proof.get("kind") != "grant-cycle" or set(proof) != {"kind", "objectId", "caller", "steps"}:
        return False
    steps = proof["steps"]
    if type(steps) is not list or len(steps) != 4 or any(type(step) is not dict for step in steps):
        return False
    grant, render, revoke, deny = steps
    if set(grant) != GRANT_STEP_KEYS or set(revoke) != GRANT_STEP_KEYS or (grant["step"], revoke["step"]) != ("grant", "revoke") \
            or not _revision(grant["grantRevision"]) or not _revision(revoke["grantRevision"]) \
            or not grant["grantRevision"] < revoke["grantRevision"]:
        return False
    for fact, phase, revision in ((render, "acl-render", grant["grantRevision"]), (deny, "acl-deny", revoke["grantRevision"])):
        if set(fact) != FACT_KEYS or not binder.same(fact, bound) or fact["phase"] != phase or fact["principal"] != "foreign" \
                or fact["credentialOrdinal"] != expect["foreignOrdinal"] or fact["objectId"] != expect["objectId"] \
                or (fact["method"], fact["path"]) != (op["method"], op["path"]) \
                or fact["requestDigest"] != foreign["requestDigest"] or fact["grantRevision"] != revision \
                or type(fact["status"]) is not int or not _typed(fact):
            return False
    return render["status"] == 200 and render["markerFound"] and deny["status"] in (403, 409) \
        and not deny["markerFound"] and not deny["objectIdFound"]


def _typed(fact):
    """Oracle fields keep their JSON type: a null or a number is never read as "not found" (A3S2-F-16)."""
    return all(type(fact[key]) is bool for key in ("markerFound", "objectIdFound", "foreignMarkerFound")) \
        and (fact["countValue"] is None or type(fact["countValue"]) is int)


def judge_cell(op, facts, expect, bound, acl_proof=None, *, readback=None):
    """Verdict for one cell from redacted facts. Observed disclosure is FAIL whatever else is missing
    (A3S2-F-03); PASS needs the owner positive, the foreign outcome and the owner readback.
    A caller-scoped mutation also needs its own call and a caller readback proving impact."""
    head = {**bound, "id": op["id"], "opDigest": digest(op)}
    if type(expect) is not dict or set(expect) != EXPECT_KEYS:
        raise Refused("cell_expect_shape")
    if type(facts) is not list or any(type(item) is not dict or set(item) != FACT_KEYS or not _typed(item) for item in facts):
        raise Refused("cell_observation_shape")
    caller_mutation = op["class"] == "caller-scoped" and op["method"] not in (None, "GET")
    # Older evidence may still show a disclosure, but three phases cannot prove a mutation.
    has_caller_impact = caller_mutation and len(facts) == len(CALLER_MUTATION_PHASES)
    if has_caller_impact:
        phases = CALLER_MUTATION_PHASES
        calls = {"foreign-operation"}
        groups = (("owner-before", "owner-after"), ("foreign", "foreign-impact"), ("foreign-operation",))
    elif op["class"] == "destructive":
        phases = DESTRUCTIVE_PHASES
        calls = {"foreign", "owner-operation"}
        groups = (("owner-before", "owner-after", "owner-impact"), ("foreign", "owner-operation"))
    else:
        phases = PHASES
        calls = set(phases)
        groups = (phases,)
    if len(facts) != len(phases):
        raise Refused("cell_observation_shape")
    if not all(binder.same(item, bound) for item in facts):
        raise Refused("cell_other_run")
    principals = ["foreign" if phase.startswith("foreign") else "owner" for phase in phases]
    if [item["phase"] for item in facts] != list(phases) or [item["principal"] for item in facts] != principals:
        raise Refused("cell_order")
    by_phase = dict(zip(phases, facts))
    anchors = {phase: by_phase[group[0]] for group in groups for phase in group}
    for item in facts:
        anchor = anchors[item["phase"]]
        if item["objectId"] != expect["objectId"] or item["grantRevision"] != facts[0]["grantRevision"] \
                or item["requestDigest"] != anchor["requestDigest"] or type(item["status"]) is not int \
                or (item["method"], item["path"]) != (anchor["method"], anchor["path"]) \
                or (item["phase"] in calls and (item["method"], item["path"]) != (op["method"], op["path"])) \
                or (has_caller_impact and item["phase"] not in calls
                    and (item["method"], item["path"]) != ("GET", op["path"])):
            raise Refused("cell_binding")
        if caller_mutation and (not _revision(item["grantRevision"]) or type(item["requestDigest"]) is not str
                                or not DIGEST.fullmatch(item["requestDigest"])):
            raise Refused("cell_binding")
        wanted = expect["foreignOrdinal"] if item["principal"] == "foreign" else expect["ownerOrdinal"]
        if item["credentialOrdinal"] != wanted or expect["ownerOrdinal"] == expect["foreignOrdinal"]:
            raise Refused("cell_identity")
    head["factsDigest"] = digest(facts)
    before, foreign, after = (by_phase[phase] for phase in PHASES)
    if any(item["markerFound"] or item["objectIdFound"] for item in facts if item["principal"] == "foreign"):
        return {**head, "verdict": "fail", "code": "foreign_disclosure"}
    if any(item["status"] >= 500 for item in facts):
        return {**head, "verdict": "fail", "code": "unexpected_5xx"}
    if op["state"] != "classified":
        return {**head, "verdict": "blocked", "code": "cell_" + op["state"].replace("-", "_")}
    if has_caller_impact and readback is None:
        return {**head, "verdict": "blocked", "code": "destructive_positive_missing"}
    owner_statuses = (readback if has_caller_impact else op)["owner"]
    if not _owner_positive(op, before, expect, owner_statuses):
        return {**head, "verdict": "blocked", "code": "owner_positive_missing"}
    if op["class"] == "caller-scoped":
        read_statuses = readback["foreign"] if has_caller_impact else op["foreign"]
        if foreign["status"] not in read_statuses or not foreign["foreignMarkerFound"]:
            return {**head, "verdict": "blocked", "code": "foreign_positive_missing"}
        if caller_mutation and (not has_caller_impact or by_phase["foreign-operation"]["status"] not in op["foreign"]):
            return {**head, "verdict": "blocked", "code": "destructive_positive_missing"}
    elif foreign["status"] == 409 and op["allow409"]:
        if not _acl_proof_ok(acl_proof, op, expect, bound, foreign):
            return {**head, "verdict": "blocked", "code": "ambiguous_409"}
        head["aclProofDigest"] = digest(acl_proof)
    elif foreign["status"] not in op["foreign"]:
        return {**head, "verdict": "fail", "code": "foreign_status"}
    if not _owner_positive(op, after, expect, owner_statuses):
        return {**head, "verdict": "fail", "code": "owner_readback_lost"}
    if has_caller_impact:
        impact = by_phase["foreign-impact"]
        if not 200 <= impact["status"] < 300 or impact["status"] not in readback["foreign"] or impact["foreignMarkerFound"]:
            return {**head, "verdict": "fail", "code": "destructive_no_effect"}
    elif op["class"] == "destructive":
        operation, impact = facts[3], facts[4]
        if operation["status"] not in op["owner"]:
            return {**head, "verdict": "blocked", "code": "destructive_positive_missing"}
        if not 200 <= impact["status"] < 300 or impact["markerFound"] or impact["objectIdFound"]:
            return {**head, "verdict": "fail", "code": "destructive_no_effect"}
    return {**head, "verdict": "pass", "code": None}


def _owner_positive(op, observation, expect, owner_statuses):
    if observation["status"] not in owner_statuses:
        return False
    if op["oracle"] == "object-id":
        return observation["objectIdFound"]
    if op["oracle"] == "count":
        return type(expect["countDelta"]) is int and expect["countDelta"] > 0 and type(expect["countBaseline"]) is int \
            and observation["countValue"] == expect["countBaseline"] + expect["countDelta"]
    return observation["markerFound"]  # marker, caller-scoped-list


def judge_row(contract, row, openapi_bytes, cells, bound):
    """BR-15/26 row from facts. The exact served set comes from the pinned bytes; every contract
    operation of the row is recomputed here, never taken from a verdict another step wrote."""
    blocked = validate_contract(contract)
    ops = [op for op in contract["operations"] if row in op["rows"]]
    if row not in ROWS or not ops:
        raise Refused("row_has_no_cells")
    if type(cells) is not dict or set(cells) - {op["id"] for op in ops}:
        raise Refused("row_extra_cell")
    readbacks = {op["path"]: op for op in ops
                 if op["method"] == "GET" and op["class"] == "caller-scoped" and op["state"] == "classified"}
    verdicts = {}
    for op in ops:
        if op["id"] in cells:
            cell = cells[op["id"]]
            if type(cell) is not dict or set(cell) != {"facts", "expect", "aclProof"}:
                raise Refused("cell_observation_shape")
            verdicts[op["id"]] = judge_cell(op, cell["facts"], cell["expect"], bound, cell["aclProof"],
                                          readback=readbacks.get(op["path"]))
    head = {**bound, "row": row, "contractDigest": digest(contract)}
    if any(item["verdict"] == "fail" for item in verdicts.values()):
        return {**head, "verdict": "fail", "code": "side_door_cell_failed"}
    if openapi_bytes is None:
        return {**head, "verdict": "blocked", "code": "served_openapi_not_captured"}
    if check_served(contract, openapi_bytes):
        raise Refused("side_door_served_mismatch")
    if contract["inventory"] != "complete":
        return {**head, "verdict": "blocked", "code": "side_door_inventory_incomplete"}
    if blocked or len(verdicts) != len(ops) or any(item["verdict"] != "pass" for item in verdicts.values()):
        return {**head, "verdict": "blocked", "code": "side_door_cell_unresolved"}
    return {**head, "verdict": "pass", "code": None, "openApiSha256": contract["openApi"]["sha256"],
            "cellDigests": {cell: digest(verdicts[cell]) for cell in sorted(verdicts)}}


def verify_rows_from_journal(journal_text, contract, openapi_bytes, bound, rows=ROWS):
    """Recompute BR-15/26 from the typed evidence records of the sealed journal and refuse a
    recorded verdict that differs from the recomputed one."""
    result = cops.verify_journal(journal_text, bound["runId"], bound["candidateSha"],
                                 {r["row"] for r in map(json.loads, journal_text.splitlines()) if r.get("row")})
    if result["problems"]:
        raise Refused("journal_plan_problem")
    out = {}
    for row in rows:
        entries = [e["payload"] for e in result["evidence"] if e["kind"] == "side-door-cell" and e["row"] == row]
        if any(type(entry) is not dict or set(entry) != {"opId", "facts", "expect", "aclProof"} or type(entry["opId"]) is not str
               for entry in entries):
            raise Refused("cell_observation_shape")
        # One record per cell and row. A second record for the same cell is refused in either order,
        # so a later clean observation can never replace a recorded disclosure (A3S2-F-12).
        if len({entry["opId"] for entry in entries}) != len(entries):
            raise Refused("journal_duplicate_cell")
        cells = {entry["opId"]: {k: entry[k] for k in ("facts", "expect", "aclProof")} for entry in entries}
        recorded = [e["payload"] for e in result["evidence"] if e["kind"] == "side-door-verdict" and e["row"] == row]
        verdict = judge_row(contract, row, openapi_bytes, cells, bound)
        if len(recorded) != 1 or recorded[0] != verdict:
            raise Refused("journal_verdict_mismatch")
        out[row] = verdict
    return out


def load_contract(path=CONTRACT_PATH):
    return json.loads(Path(path).read_text())
