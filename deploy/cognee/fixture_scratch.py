"""A3 S2 protected fixture scratch and cleanup (design §2, §5.1). Dormant under the legacy contract.

The BR-16 fixture request, its ack, the live input and both twins live only here: a 0700
directory per run and row with a request side and an ack side, outside the evidence export.
Control registers the scratch in its inventory *before* allocating it. It purges both sides when
the row ends, whether by success, failure or cancel (`with` block), and when the TTL lapses
(`expire`), so a token is never readable past its TTL. Each purge writes a verified-empty
receipt that lists what was actually present afterwards and carries the run binding (A3S2-F-08). A
runner that was lost is reconciled from the inventory: every residue is purged, and a scratch that
cannot be purged is quarantined, which blocks publication until a later reconcile verifies it empty.
"""

import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import time
from pathlib import Path

_spec = importlib.util.spec_from_file_location("a3_binding", Path(__file__).resolve().parent / "a3_binding.py")
binder = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(binder)

SIDES = ("request", "ack")
NAME = re.compile(r"[a-z][a-z0-9-]{0,31}")
TTL_S = 120


class ScratchError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _record(inventory, entry):
    with Path(inventory).open("a") as output:
        output.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")


def _entries(inventory):
    path = Path(inventory)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line]


class FixtureScratch:
    def __init__(self, root, inventory, bound, row, clock=time.time, ttl_s=TTL_S):
        try:
            self.bound = binder.binding(bound["runId"], bound["candidateSha"], bound["environment"])
        except (binder.Refused, KeyError, TypeError):
            raise ScratchError("scratch_binding") from None
        if not re.fullmatch(r"BR-\d{2}", row):
            raise ScratchError("scratch_binding")
        self.root, self.inventory, self.clock, self.ttl_s = Path(root), Path(inventory), clock, ttl_s
        self.path = self.root / self.bound["runId"] / row
        self.row = row
        # Inventory first: a crash after this line still leaves a record to reconcile from.
        _record(self.inventory, {"type": "allocate", **self.bound, "row": row, "path": str(self.path),
                                 "at": clock(), "ttlS": ttl_s})
        self.path.mkdir(mode=0o700, parents=True, exist_ok=False)
        os.chmod(self.path, 0o700)
        for side in SIDES:
            (self.path / side).mkdir(mode=0o700)

    def __enter__(self):
        return self

    def __exit__(self, kind, error, trace):
        # Success, failure and cancel (KeyboardInterrupt, CancelledError) all purge both sides.
        self.receipt = self.purge(outcome="success" if kind is None else "failure" if issubclass(kind, Exception) else "cancel")
        return False

    def _live(self):
        if self.clock() > self._allocated_at() + self.ttl_s:
            self.purge(outcome="ttl")
            raise ScratchError("scratch_ttl_expired")

    def put(self, side, name, data):
        if side not in SIDES or not NAME.fullmatch(name) or type(data) is not bytes:
            raise ScratchError("scratch_entry")
        self._live()
        target = self.path / side / name
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(data)
        return target

    def take(self, side, name):
        """Read and remove one entry; refused (and both sides purged) once the TTL has lapsed."""
        if side not in SIDES or not NAME.fullmatch(name):
            raise ScratchError("scratch_entry")
        self._live()
        target = self.path / side / name
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as source:
            data = source.read()
        target.unlink()
        return data

    def _allocated_at(self):
        for entry in reversed(_entries(self.inventory)):
            if entry["type"] == "allocate" and entry["path"] == str(self.path):
                return entry["at"]
        raise ScratchError("scratch_not_registered")

    def purge(self, outcome="success"):
        """Delete both sides and the directory, then verify; record the verified-empty receipt."""
        return purge_path(self.path, self.inventory, self.clock, self.bound, outcome)


def _listing(path):
    if not (path.exists() or path.is_symlink()):
        return []
    if path.is_symlink() or not path.is_dir():
        return [path.name]
    return sorted(str(item.relative_to(path)) for item in path.rglob("*")) or ["."]


def purge_path(path, inventory, clock, bound, outcome):
    path = Path(path)
    if path.is_symlink():
        path.unlink()
    elif path.exists():
        for walk_root, dirs, _files in os.walk(path):
            for name in dirs:
                os.chmod(Path(walk_root) / name, stat.S_IRWXU)
        shutil.rmtree(path)
    receipt = verify_empty(path, bound, outcome, clock())
    _record(inventory, {"type": "purge", **receipt})
    return receipt


def verify_empty(path, bound, outcome, at):
    """Receipt from what is actually present at `path` now, bound to run, candidate and environment."""
    path = Path(path)
    listing = _listing(path)
    body = {**bound, "path": str(path), "outcome": outcome, "at": at, "residue": listing, "verifiedEmpty": not listing}
    return {**body, "digest": hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}


def expire(inventory, clock=time.time):
    """Control's TTL sweep: purge every registered scratch whose TTL lapsed, on both sides."""
    receipts = []
    for entry in _entries(inventory):
        if entry["type"] == "allocate" and clock() > entry["at"] + entry["ttlS"] and Path(entry["path"]).exists():
            bound = {key: entry[key] for key in binder.BINDING_KEYS}
            receipts.append(purge_path(entry["path"], inventory, clock, bound, "ttl"))
    return receipts


def reconcile(inventory, clock=time.time, purge=purge_path):
    """After a runner loss or cancel: every allocated scratch must end verified empty. A purge
    that fails puts the path in quarantine. Publication requires `clean`."""
    allocated = {entry["path"]: {key: entry[key] for key in binder.BINDING_KEYS}
                 for entry in _entries(inventory) if entry["type"] == "allocate"}
    quarantined, verified = [], []
    for path, bound in allocated.items():
        try:
            receipt = purge(path, inventory, clock, bound, "reconcile")
        except OSError:
            receipt = {"verifiedEmpty": False}
        if receipt["verifiedEmpty"]:
            verified.append(path)
        else:
            quarantined.append(path)
            _record(inventory, {"type": "quarantine", **bound, "path": path, "at": clock()})
    return {"clean": not quarantined, "verified": verified, "quarantined": quarantined}


def scan_for_secrets(texts, secrets):
    """No token, input or key may appear in a journal, ack, log or artifact."""
    needles = [item for item in secrets if type(item) is str and item]
    # A token split across lines or with its header trimmed still leaks its payload or signature.
    needles += [part for item in needles for part in item.split(".") if len(part) >= 16]
    for name, text in texts.items():
        if any(needle in text for needle in needles):
            raise ScratchError(f"secret_in_evidence:{name}")
