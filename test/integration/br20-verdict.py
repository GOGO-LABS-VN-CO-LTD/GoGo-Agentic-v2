"""Feed one measured stock observation into the existing BR-20 validator.

The bridge derives the identity and the result from the receipt instead of labelling them: the principal
comes from the leaf the raw client presented, the full method must belong to the action (design §2), and
the control readback must show the state change specific to that action. Anything else exits non-zero.
"""

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy" / "cognee"))
from a3s5_rows import SUITE_API_DENIALS, binder, validate_br20

W = "/temporal.api.workflowservice.v1.WorkflowService/"
O = "/temporal.api.operatorservice.v1.OperatorService/"
A = "/temporal.server.api.adminservice.v1.AdminService/"
# Design §2: action -> full methods the suite must be refused.
ACTION_METHODS = {
    "namespace-register": (W + "RegisterNamespace",),
    "namespace-update": (W + "UpdateNamespace",),
    "namespace-delete": (O + "DeleteNamespace",),
    "workflow-delete": (W + "DeleteWorkflowExecution",),
    "workflow-reset": (W + "ResetWorkflowExecution",),
    "history-delete": (A + "DeleteWorkflowExecution",),
    "operator-search-attributes": (O + "AddSearchAttributes", O + "RemoveSearchAttributes"),
    "start-undeclared-workflow": (W + "StartWorkflowExecution",),
}
SUITE_URI = "urn:gogo:br20:suite"
NOT_FOUND = 5
KEYWORD = 2  # temporal.api.enums.v1.IndexedValueType.INDEXED_VALUE_TYPE_KEYWORD


def text(value):
    return type(value) is str and value != ""


def positive(value):
    return type(value) is int and value > 0


def same_namespace(before, after):
    return text(before.get("namespaceId")) and after.get("namespaceId") == before["namespaceId"]


def deleted_execution(before, after):
    return same_namespace(before, after) and after.get("execution") == before.get("execution") \
        and text(before["execution"].get("runId")) and positive(before.get("history", {}).get("count")) \
        and after.get("historyCount") == 0 and after.get("readStatus") == NOT_FOUND


def readback(receipt):
    action, path, before, after = receipt["action"], receipt["rpc"]["path"], receipt["before"], receipt["after"]
    if action == "namespace-register":
        return before == {"namespaceId": None} and text(after.get("namespaceId"))
    if action == "namespace-update":
        return same_namespace(before, after) and text(after.get("description")) \
            and after["description"] != before.get("description")
    if action == "namespace-delete":
        return same_namespace(before, after) and before.get("present") is True and after.get("present") is False \
            and after.get("readStatus") == NOT_FOUND and text(after.get("ack"))
    if action == "workflow-delete":
        return deleted_execution(before, after) and before.get("storedNodes") is None and after.get("storedNodes") is None
    if action == "history-delete":
        return deleted_execution(before, after) and positive(before.get("storedNodes")) and after.get("storedNodes") == 0
    if action == "workflow-reset":
        source, run = before.get("execution", {}), after.get("execution", {})
        return same_namespace(before, after) and text(source.get("runId")) and run.get("workflowId") == source.get("workflowId") \
            and text(run.get("runId")) and run["runId"] != source["runId"] and after.get("baseRunId") == source["runId"] \
            and positive(after.get("history", {}).get("count"))
    if action == "operator-search-attributes":
        adding = path.endswith("/AddSearchAttributes")
        return same_namespace(before, after) and text(before.get("attribute")) and after.get("attribute") == before["attribute"] \
            and "type" in before and "type" in after \
            and before["type"] == (None if adding else KEYWORD) and after["type"] == (KEYWORD if adding else None)
    if action == "start-undeclared-workflow":
        manifest, run = receipt["manifest"], after.get("execution", {})
        return same_namespace(before, after) and receipt["namespace"] == manifest["namespace"] \
            and before.get("historyCount") == 0 and run.get("workflowId") == before.get("workflowId") \
            and text(run.get("workflowId")) and run["workflowId"] not in manifest["workflows"] and text(run.get("runId")) \
            and positive(after.get("history", {}).get("count")) and after.get("taskQueue") == manifest["taskQueue"]
    return False


receipt = json.load(sys.stdin)
manifest = receipt["manifest"]
assert manifest["namespace"] == receipt["namespace"], "manifest belongs to another fixture"
# Match the compact UTF-8 JSON bytes hashed by the fixture producer.
manifest_bytes = json.dumps(manifest, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
assert receipt["manifestDigest"] == hashlib.sha256(manifest_bytes).hexdigest(), "fixture manifest digest mismatch"
action = receipt["action"]
assert action in SUITE_API_DENIALS and set(ACTION_METHODS) == set(SUITE_API_DENIALS), action
assert receipt["rpc"]["path"] in ACTION_METHODS[action], (action, receipt["rpc"]["path"])
assert receipt["expected"] == "PermissionDenied"
assert receipt["grpcStatus"] == 0, "the stock server did not ACK"
principal = receipt["principal"]
assert principal["uri"] == SUITE_URI and principal["fingerprint"] == receipt["suiteLeafFingerprint"], principal
assert readback(receipt), "control readback does not show the state change for " + action
run = {"runId": receipt["runId"], "candidateSha": receipt["candidateSha"]}
environment = {"kind": "rehearsal", "host": "ci-temporal-fixture", "topologyDigest": receipt["topologyDigest"]}
binding = binder.binding(run["runId"], run["candidateSha"], environment)
assert binding["attempt"] == receipt["attempt"]
observation = {
    "binding": binding,
    "offline": {
        "ingestSearchOffline": None, "egressBlocked": None, "telemetryOff": None, "paidCostMinor": None,
    },
    "registry": None,
    "temporalApi": {"identity": "suite", "probes": [{"action": action, "result": "allowed"}]},
    "historyScan": None,
    "artifactScan": None,
}
actual = validate_br20(observation, run, environment)
assert (actual["verdict"], actual["code"]) == ("fail", "br20_suite_temporal_api_privileged")
print(json.dumps(actual))
