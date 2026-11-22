"""A3 S2 trusted executors for the C-OPS operations S2 enables (A3S2-F-09, SA decision 8). Dormant.

`build_v2_executors` refuses unless trusted policy selects `a3-rev2`, so the shipped legacy policy
can never reach these. The driver does not call them yet: S3 runs the BR-16/18 candidate cases, and
real dispatch stays behind G0 and trusted admission.

D-3 sourcing:
- The key is the run's own test key. `RunKeys.generate` is the only way a key enters, which is the
  same per-run `token_hex(32)` the driver gives Cognee. There is no setter, so a production or
  external key cannot be injected.
- The principal is the disposable one control registered for this run and row (`Principals`).
  Its current password fingerprint is computed from the stored hash, which control reads itself.
- The audience comes from the pinned bearer-strategy record (`jwt-strategy-pin.json`).
Each executor returns a receipt digest. cops records `done` only for a well-formed receipt, so an
empty or failing executor is recorded as failed.
"""

import hashlib
import importlib.util
import json
import secrets
import time
from pathlib import Path

_here = Path(__file__).resolve().parent


def _load(name):
    spec = importlib.util.spec_from_file_location(name, _here / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


binder = _load("a3_binding")
jwt = _load("jwt_fixture")
br18 = _load("br18")
cops = binder.cops
Refused = cops.Refused


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class RunKeys:
    """Per-run test keys, created here and nowhere else."""

    def __init__(self):
        self._keys = {}

    def generate(self, run_id):
        if run_id in self._keys or not binder.RUN.fullmatch(run_id):
            raise Refused("run_key_exists_or_invalid")
        self._keys[run_id] = secrets.token_hex(32)
        return hashlib.sha256(self._keys[run_id].encode()).hexdigest()

    def key_for(self, run_id):
        if run_id not in self._keys:
            raise Refused("run_key_missing")
        return self._keys[run_id]


class Principals:
    """Disposable principals control registered per run and row. `read_hash` is control's own read
    of the principal's current stored password hash (live: Cognee's user table; not wired yet)."""

    def __init__(self):
        self._by_row = {}

    def register(self, run_id, row, sub, read_hash):
        if (run_id, row) in self._by_row:
            raise Refused("principal_exists")
        self._by_row[(run_id, row)] = (sub, read_hash)

    def lookup(self, run_id, row):
        if (run_id, row) not in self._by_row:
            raise Refused("principal_not_registered")
        return self._by_row[(run_id, row)]


def jwt_fixture_executor(bound, keys, principals, strategy_pin, scratch, clock=time.time):
    """BR-16 `jwt-fixture`. Reads the live input control placed in the request side of the protected
    scratch (from its own private login), verifies it, makes and re-verifies the pair, writes both
    twins to the ack side, and returns a receipt digest without any token."""
    bound = binder.binding(bound["runId"], bound["candidateSha"], bound["environment"])

    def execute():
        key = keys.key_for(bound["runId"])
        sub, read_hash = principals.lookup(bound["runId"], "BR-16")
        audience = jwt.pinned_audience(strategy_pin)
        token = scratch.take("request", "input").decode("ascii")
        now = int(clock())
        pair = jwt.make_pair(token, key, audience, sub, lambda _sub: jwt.password_fingerprint(key, read_hash()), now)
        receipt = jwt.verify_pair(token, pair, key, now, bound)
        scratch.put("ack", "live", pair["live"].encode())
        scratch.put("ack", "expired", pair["expired"].encode())
        return {"row": "BR-16", "op": "jwt-fixture", "receiptDigest": _digest(receipt)}
    return execute


def br18_probe_executor(bound, manifest, read_store_digest, records, seq_source, clock=time.monotonic_ns):
    """BR-18 `probe`. `read_store_digest(dataset_ordinal)` is control's read-only digest of B's store
    (live: the dataset's LanceDB/Ladybug files in the Cognee volume; not wired yet). Each call appends
    one probe record to `records` for partition-probe.json and returns its receipt digest."""
    bound = binder.binding(bound["runId"], bound["candidateSha"], bound["environment"])
    parts = br18.validate_manifest(manifest)

    def execute():
        if len(records) >= 2:
            raise Refused("probe_quota")
        start = clock()
        value = read_store_digest(parts["B"])
        end = clock()
        if type(value) is not str or not br18.DIGEST.fullmatch(value) or not start < end:
            raise Refused("probe_store_unreadable")
        phase = ("before", "after")[len(records)]
        record = {**bound, "row": "BR-18", "phase": phase, "seq": seq_source(), "eventId": f"{bound['runId']}:BR-18:probe:{phase}",
                  "intervalNs": [start, end], "fixtures": sorted(d["ordinal"] for d in manifest["documents"]),
                  "storeDigests": {str(parts["B"]): value}}
        records.append(record)
        return {"row": "BR-18", "op": "probe", "receiptDigest": _digest(record)}
    return execute


def not_wired(what):
    """Live readers that need the running Cognee container stay unwired until an Owner-approved run."""
    def reader(*_args):
        raise Refused(f"not_wired_{what}")
    return reader


def build_v2_executors(policy_path, bound, keys, principals, scratch, records, seq_source, read_store_digest=None):
    """The executor table for a v2 channel. Refused unless trusted policy selected a3-rev2."""
    if cops.select_contract(policy_path) != "a3-rev2":
        raise Refused("contract_v2_not_selected")
    return {"jwt-fixture": jwt_fixture_executor(bound, keys, principals, jwt.load_strategy_pin(), scratch),
            "probe": br18_probe_executor(bound, br18.load_manifest(), read_store_digest or not_wired("store_digest"), records,
                                         seq_source)}
