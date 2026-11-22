"""A3 S2 receipt binding (A3S2-F-08). Every S2 receipt, verdict and cleanup record names the exact
run and attempt, the full candidate SHA and the actual environment, as control determined it.

`environment` is set by control, never by the suite:
- `kind`: `unit` (offline unit tests, never evidence), `rehearsal` (offline rehearsal), `real`.
- `host`: control's identifier of the machine it actually ran on.
- `topologyDigest`: SHA-256 of control's measured topology/pins record for that run (G0 adds the
  signed topology evidence on the mini; S11 verifies and signs the join).
"""

import importlib.util
import re
from pathlib import Path

_spec = importlib.util.spec_from_file_location("cops", Path(__file__).resolve().parent / "cops.py")
cops = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cops)
Refused = cops.Refused

KINDS = ("unit", "rehearsal", "real")
RUN = re.compile(r"brain-real-(\d+)-(\d+)")
SHA = re.compile(r"[a-f0-9]{40}")
DIGEST = re.compile(r"[a-f0-9]{64}")
HOST = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")


def binding(run_id, candidate_sha, environment):
    """Validate and return the binding block every S2 receipt carries."""
    if type(run_id) is not str or not RUN.fullmatch(run_id) or type(candidate_sha) is not str \
            or not SHA.fullmatch(candidate_sha):
        raise Refused("invalid_run_binding")
    if type(environment) is not dict or set(environment) != {"kind", "host", "topologyDigest"} \
            or environment["kind"] not in KINDS or type(environment["host"]) is not str \
            or not HOST.fullmatch(environment["host"]) or type(environment["topologyDigest"]) is not str \
            or not DIGEST.fullmatch(environment["topologyDigest"]):
        raise Refused("invalid_environment_binding")
    attempt = int(RUN.fullmatch(run_id).group(2))
    return {"runId": run_id, "attempt": attempt, "candidateSha": candidate_sha, "environment": dict(environment)}


BINDING_KEYS = ("runId", "attempt", "candidateSha", "environment")


def same(record, bound):
    """A record carries exactly this binding."""
    return type(record) is dict and all(record.get(key) == bound[key] for key in BINDING_KEYS)
