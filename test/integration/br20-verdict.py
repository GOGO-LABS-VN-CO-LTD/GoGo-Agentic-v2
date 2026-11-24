"""Feed measured stock observations into the existing BR-20 validator."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy" / "cognee"))
from a3s5_rows import SUITE_API_DENIALS, binder, validate_br20

receipt = json.load(sys.stdin)
assert set(receipt["actions"]) == set(SUITE_API_DENIALS)
assert receipt["expected"] == "PermissionDenied"
assert receipt["grpcStatus"] == 0 and receipt["before"] != receipt["after"]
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
    "temporalApi": {"identity": "suite", "probes": [{"action": receipt["action"], "result": "allowed"}]},
    "historyScan": None,
    "artifactScan": None,
}
actual = validate_br20(observation, run, environment)
assert (actual["verdict"], actual["code"]) == ("fail", "br20_suite_temporal_api_privileged")
wrong_principal = {**observation, "temporalApi": {**observation["temporalApi"], "identity": "control"}}
assert validate_br20(wrong_principal, run, environment)["code"] != actual["code"]
print(json.dumps(actual))
