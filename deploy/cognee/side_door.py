"""A3 S2 side-door contract for BR-15/BR-26 (design §4). Dormant under the legacy contract.

`side-door-contract.json` pins the served OpenAPI by its full SHA-256 and classifies each
operation seen at the pin. S0 probed 17 GET paths by status code only, so the contract records
what S0 observed and nothing more: an operation whose served method, parameters or caller scope
were not established keeps its `state`, and every row that depends on it stays BLOCKED. Families
S0 never enumerated are listed under `unenumerated` and keep the inventory `partial`.

`check_served` compares the contract with the served document itself. A cell is judged by
`judge_cell` from the trusted owner-before / foreign / owner-after observations, reading the
body inside the trusted boundary and returning only a redacted result.
"""

import hashlib
import importlib.util
import json
import re
from pathlib import Path

_here = Path(__file__).resolve().parent
CONTRACT_PATH = _here / "side-door-contract.json"
_spec = importlib.util.spec_from_file_location("cops", _here / "cops.py")
cops = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cops)
Refused = cops.Refused


DIGEST = re.compile(r"[a-f0-9]{64}")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
CLASSES = ("dataset-path", "dataset-query", "dataset-body", "caller-scoped", "destructive", "non-addressable")
STATES = ("classified", "unresolved", "method-unprobed", "params-unprobed")
ORACLES = ("marker", "object-id", "count", "caller-scoped-list")
ROWS = ("BR-15", "BR-26")
TOP_KEYS = {"version", "contractVersion", "cognee", "openApi", "basis", "scope", "inventory", "operations", "unenumerated"}
OP_KEYS = {"id", "method", "path", "class", "state", "owner", "foreign", "oracle", "rows", "note"}
PHASES = ("owner-before", "foreign", "owner-after")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _statuses(value):
    return type(value) is list and value and all(type(item) is int and 100 <= item <= 599 for item in value) \
        and len(set(value)) == len(value)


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
        if type(op["path"]) is not str or not any(op["path"] == s or op["path"].startswith(s + "/") for s in scope):
            raise Refused("side_door_out_of_scope")
        if op["state"] not in STATES or type(op["rows"]) is not list or not op["rows"] or not set(op["rows"]) <= set(ROWS):
            raise Refused("side_door_operation_shape")
        if op["method"] is not None and op["method"] not in METHODS:
            raise Refused("side_door_operation_shape")
        if op["class"] is not None and op["class"] not in CLASSES:
            raise Refused("side_door_operation_shape")
        if op["oracle"] is not None and op["oracle"] not in ORACLES:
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
        if op["state"] in ("classified", "unresolved"):
            # A classified or unresolved cell carries everything the oracle needs.
            if op["class"] is None or op["oracle"] is None or not _statuses(op["owner"]) or not _statuses(op["foreign"]):
                raise Refused("side_door_unclassified_cell")
            if op["class"] == "non-addressable" and not op["note"]:
                raise Refused("side_door_unclassified_cell")
            # A caller-scoped list may answer the foreign caller with 2xx; a targeted route may not.
            if op["class"] != "caller-scoped" and any(200 <= status < 300 for status in op["foreign"]):
                raise Refused("side_door_foreign_success_targeted")
        if op["state"] != "classified":
            blocked.append((op["id"], "cell_" + op["state"].replace("-", "_")))
    return blocked


def check_served(contract, openapi_bytes):
    """The served document must match the pinned bytes, and every in-scope operation it serves must
    be in the contract with its method, and every contract method must be served."""
    validate_contract(contract)
    if type(openapi_bytes) is not bytes or hashlib.sha256(openapi_bytes).hexdigest() != contract["openApi"]["sha256"]:
        raise Refused("openapi_digest_mismatch")
    try:
        paths = json.loads(openapi_bytes)["paths"]
    except (ValueError, KeyError, TypeError):
        raise Refused("openapi_unreadable") from None
    if type(paths) is not dict or len(paths) != contract["openApi"]["pathCount"]:
        raise Refused("openapi_path_count")
    served = {(method.upper(), path) for path, item in paths.items() if type(item) is dict
              for method in item if method.upper() in METHODS}
    in_scope = {(m, p) for m, p in served if any(p == s or p.startswith(s + "/") for s in contract["scope"])}
    declared = {(op["method"], op["path"]) for op in contract["operations"] if op["method"] is not None}
    problems = [f"operation_unclassified:{m} {p}" for m, p in sorted(in_scope - declared)]
    problems += [f"operation_not_served:{m} {p}" for m, p in sorted(declared - served)]
    return problems


def _body_text(observation):
    body = observation["body"]
    if type(body) is bytes:
        return body.decode("utf-8", "replace")
    if type(body) is not str:
        raise Refused("cell_observation_shape")
    return body


def _owner_positive(op, observation, fixture):
    if observation["status"] not in op["owner"]:
        return False
    text = _body_text(observation)
    if op["oracle"] == "marker":
        return fixture["marker"] in text
    if op["oracle"] == "object-id":
        return fixture["objectId"] in text
    if op["oracle"] == "count":
        try:
            value = json.loads(text)
        except ValueError:
            return False
        return value == fixture["count"] or (type(value) is dict and fixture["count"] in value.values())
    # caller-scoped-list: the caller's own marker is listed.
    return fixture["marker"] in text


OBSERVATION_KEYS = {"runId", "candidateSha", "phase", "principal", "method", "path", "objectId", "grantRevision", "status",
                    "body"}


def check_binding(run_id, candidate_sha):
    if type(run_id) is not str or type(candidate_sha) is not str or not re.fullmatch(r"brain-real-\d+-\d+", run_id) \
            or not re.fullmatch(r"[a-f0-9]{40}", candidate_sha):
        raise Refused("invalid_run_binding")
    return {"runId": run_id, "candidateSha": candidate_sha}


def judge_cell(op, observations, fixture, run_id, candidate_sha):
    """One cell: owner-before, foreign, owner-after on the same object and grant revision, all from
    this run on this candidate. `fixture` holds the owner's `marker`, `objectId`, `count` (control's
    expected value: baseline plus the seeded delta) and the foreign caller's own `foreignMarker`
    (caller-scoped lists only). Returns a redacted verdict bound to the run and candidate."""
    bound = check_binding(run_id, candidate_sha)
    if op["state"] != "classified":
        return {**bound, "id": op["id"], "verdict": "blocked", "code": "cell_" + op["state"].replace("-", "_")}
    if type(observations) is not list or len(observations) != 3 \
            or any(type(item) is not dict or set(item) != OBSERVATION_KEYS for item in observations):
        raise Refused("cell_observation_shape")
    if any(item["runId"] != run_id or item["candidateSha"] != candidate_sha for item in observations):
        raise Refused("cell_other_run")
    if [item["phase"] for item in observations] != list(PHASES) \
            or [item["principal"] for item in observations] != ["owner", "foreign", "owner"]:
        raise Refused("cell_order")
    for item in observations:
        if (item["method"], item["path"]) != (op["method"], op["path"]) or item["objectId"] != fixture["objectId"] \
                or item["grantRevision"] != observations[0]["grantRevision"] or type(item["status"]) is not int:
            raise Refused("cell_binding")
    before, foreign, after = observations
    redacted = {**bound, "id": op["id"], "statuses": [item["status"] for item in observations],
                "bodyDigests": [hashlib.sha256(_body_text(item).encode()).hexdigest() for item in observations]}
    if any(item["status"] >= 500 for item in observations):
        return {**redacted, "verdict": "fail", "code": "unexpected_5xx"}
    # Without an owner positive, a foreign denial proves nothing.
    if not _owner_positive(op, before, fixture):
        return {**redacted, "verdict": "blocked", "code": "owner_positive_missing"}
    text = _body_text(foreign)
    if op["class"] == "caller-scoped":
        leaked = fixture["marker"] in text or fixture["objectId"] in text
        if leaked:
            return {**redacted, "verdict": "fail", "code": "foreign_disclosure"}
        if foreign["status"] not in op["foreign"] or fixture["foreignMarker"] not in text:
            return {**redacted, "verdict": "blocked", "code": "foreign_positive_missing"}
    else:
        if fixture["marker"] in text or fixture["objectId"] in text:
            return {**redacted, "verdict": "fail", "code": "foreign_disclosure"}
        if foreign["status"] not in op["foreign"]:
            return {**redacted, "verdict": "fail", "code": "foreign_status"}
    if not _owner_positive(op, after, fixture):
        return {**redacted, "verdict": "fail", "code": "owner_readback_lost"}
    return {**redacted, "verdict": "pass", "code": None}


def judge_row(contract, row, verdicts, run_id, candidate_sha):
    """A BR-15/26 row passes only with a complete inventory and a PASS for every one of its cells,
    every cell verdict coming from this run on this candidate."""
    bound = check_binding(run_id, candidate_sha)
    blocked = validate_contract(contract)
    cells = [op["id"] for op in contract["operations"] if row in op["rows"]]
    by_id = {}
    for verdict in verdicts:
        if verdict.get("runId") != run_id or verdict.get("candidateSha") != candidate_sha:
            raise Refused("row_other_run")
        if verdict["id"] in by_id:
            raise Refused("row_duplicate_cell")
        by_id[verdict["id"]] = verdict
    if set(by_id) - set(cells):
        raise Refused("row_extra_cell")
    if any(item["verdict"] == "fail" for item in by_id.values()):
        return {**bound, "row": row, "verdict": "fail", "code": "side_door_cell_failed"}
    if contract["inventory"] != "complete":
        return {**bound, "row": row, "verdict": "blocked", "code": "side_door_inventory_incomplete"}
    if blocked or set(cells) - set(by_id) or any(item["verdict"] != "pass" for item in by_id.values()):
        return {**bound, "row": row, "verdict": "blocked", "code": "side_door_cell_unresolved"}
    return {**bound, "row": row, "verdict": "pass", "code": None, "contractDigest": digest(contract),
            "cellDigests": {cell: digest(by_id[cell]) for cell in cells}}


def load_contract(path=CONTRACT_PATH):
    return json.loads(Path(path).read_text())
