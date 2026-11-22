"""A3 S2 protected fixture scratch and cleanup (design §2, §5.1). Dormant under the legacy contract.

The BR-16 fixture request, its ack, the live input and both twins live only here: a 0700
directory per run and row with a request side and an ack side, outside the evidence export.
Control registers the scratch in its inventory *before* allocating it, purges both sides right
after the row, and proves the result with a verified-empty check. A runner that was lost or
cancelled is reconciled from the inventory: every residue is purged, and a scratch that cannot be
purged is quarantined, which blocks publication until a later reconcile verifies it empty.
"""

import hashlib
import json
import os
import re
import shutil
import stat
import time
from pathlib import Path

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
    def __init__(self, root, inventory, run_id, row, clock=time.time, ttl_s=TTL_S):
        if not re.fullmatch(r"brain-real-\d+-\d+", run_id) or not re.fullmatch(r"BR-\d{2}", row):
            raise ScratchError("scratch_binding")
        self.root, self.inventory, self.clock, self.ttl_s = Path(root), Path(inventory), clock, ttl_s
        self.path = self.root / run_id / row
        self.run_id, self.row = run_id, row
        # Inventory first: a crash after this line still leaves a record to reconcile from.
        _record(self.inventory, {"type": "allocate", "runId": run_id, "row": row, "path": str(self.path),
                                 "at": clock(), "ttlS": ttl_s})
        self.path.mkdir(mode=0o700, parents=True, exist_ok=False)
        os.chmod(self.path, 0o700)
        for side in SIDES:
            (self.path / side).mkdir(mode=0o700)

    def put(self, side, name, data):
        if side not in SIDES or not NAME.fullmatch(name) or type(data) is not bytes:
            raise ScratchError("scratch_entry")
        if self.clock() > self._allocated_at() + self.ttl_s:
            raise ScratchError("scratch_ttl_expired")
        target = self.path / side / name
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(data)
        return target

    def _allocated_at(self):
        for entry in reversed(_entries(self.inventory)):
            if entry["type"] == "allocate" and entry["path"] == str(self.path):
                return entry["at"]
        raise ScratchError("scratch_not_registered")

    def purge(self):
        """Delete both sides and the directory, then verify; record the verified-empty receipt."""
        return purge_path(self.path, self.inventory, self.clock)


def purge_path(path, inventory, clock=time.time):
    path = Path(path)
    if path.is_symlink():
        path.unlink()
    elif path.exists():
        for walk_root, dirs, _files in os.walk(path):
            for name in dirs:
                os.chmod(Path(walk_root) / name, stat.S_IRWXU)
        shutil.rmtree(path)
    receipt = verify_empty(path)
    _record(inventory, {"type": "purge", "path": str(path), "at": clock(), "verifiedEmpty": receipt["verifiedEmpty"]})
    return receipt


def verify_empty(path):
    path = Path(path)
    present = path.exists() or path.is_symlink()
    return {"path": str(path), "verifiedEmpty": not present,
            "digest": hashlib.sha256(f"{path}:{int(present)}".encode()).hexdigest()}


def reconcile(inventory, clock=time.time, purge=purge_path):
    """After a runner loss or cancel: every allocated scratch must end verified empty. A purge
    that fails puts the path in quarantine. Publication requires `clean`."""
    allocated = [entry["path"] for entry in _entries(inventory) if entry["type"] == "allocate"]
    quarantined, verified = [], []
    for path in dict.fromkeys(allocated):
        try:
            receipt = purge(path, inventory, clock)
        except OSError:
            receipt = {"verifiedEmpty": False}
        if receipt["verifiedEmpty"]:
            verified.append(path)
        else:
            quarantined.append(path)
            _record(inventory, {"type": "quarantine", "path": path, "at": clock()})
    return {"clean": not quarantined, "verified": verified, "quarantined": quarantined}


def scan_for_secrets(texts, secrets):
    """No token, input or key may appear in a journal, ack, log or artifact."""
    needles = [item for item in secrets if type(item) is str and item]
    # A token split across lines or with its header trimmed still leaks its payload or signature.
    needles += [part for item in needles for part in item.split(".") if len(part) >= 16]
    for name, text in texts.items():
        if any(needle in text for needle in needles):
            raise ScratchError(f"secret_in_evidence:{name}")
