"""#576 B1 F-05: build the offline Hugging Face hub cache the gate image reads, from models.json only.

Each file is fetched from its exact commit (`/resolve/<40-hex revision>/<path>`), size-limited while streaming, and
accepted only if its size and sha256 match the manifest. The result is the standard hub layout
(`hub/models--<org>--<name>/refs/main` without a newline, `snapshots/<revision>/<path>`), which gliner2, fastembed
and transformers resolve with HF_HUB_OFFLINE=1. A finished cache is written atomically and carries the manifest
digest, so a CI cache keyed by that digest can never serve other weights.

Usage:
  fetch_models.py fetch  <models.json> <out-dir>   download into <out-dir> (must not exist)
  fetch_models.py verify <models.json> <out-dir>   re-hash an existing (e.g. restored) cache
  fetch_models.py digest <models.json>             print the manifest digest (cache key)
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import urllib.request

REVISION = re.compile(r"^[0-9a-f]{40}$")
REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")
PATH = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*(?:/[A-Za-z0-9_][A-Za-z0-9._-]*)*$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
STAMP = "f05-models.sha256"
CHUNK = 1 << 20


class Refused(Exception):
    pass


def load(manifest_path: str) -> tuple[dict, str]:
    raw = open(manifest_path, "rb").read()
    doc = json.loads(raw)
    if doc.get("version") != 1 or not isinstance(doc.get("repos"), list) or not doc["repos"]:
        raise Refused("manifest version or repos")
    for repo in doc["repos"]:
        if not REPO.match(repo.get("repo", "")) or not REVISION.match(repo.get("revision", "")):
            raise Refused("repo or revision not pinned")
        for entry in repo.get("files") or []:
            if not PATH.match(entry.get("path", "")) or ".." in entry["path"].split("/"):
                raise Refused("file path")
            if not isinstance(entry.get("size"), int) or entry["size"] <= 0 or not SHA256.match(entry.get("sha256", "")):
                raise Refused("file size or sha256")
        if not repo.get("files"):
            raise Refused("repo without files")
    return doc, hashlib.sha256(raw).hexdigest()


def folder(repo: str) -> str:
    return "models--" + repo.replace("/", "--")


def _hash_file(path: str, size: int) -> str:
    if os.path.getsize(path) != size:
        raise Refused(f"size mismatch: {path}")
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def _download(url: str, target: str, size: int, sha256: str) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "gogo-f05-fetch/1"})
    digest = hashlib.sha256()
    received = 0
    with urllib.request.urlopen(request, timeout=60) as response, open(target, "xb") as out:
        if response.status != 200:
            raise Refused(f"status {response.status}: {url}")
        while True:
            block = response.read(CHUNK)
            if not block:
                break
            received += len(block)
            if received > size:
                raise Refused(f"oversized: {url}")
            digest.update(block)
            out.write(block)
    if received != size or digest.hexdigest() != sha256:
        raise Refused(f"size or sha256 mismatch: {url}")


def verify(doc: dict, digest: str, root: str) -> int:
    stamp = os.path.join(root, STAMP)
    if not os.path.isfile(stamp) or open(stamp, encoding="ascii").read() != digest:
        raise Refused("cache stamp differs from the manifest")
    count = 0
    for repo in doc["repos"]:
        base = os.path.join(root, "hub", folder(repo["repo"]))
        if open(os.path.join(base, "refs", "main"), encoding="ascii").read() != repo["revision"]:
            raise Refused(f"refs/main differs: {repo['repo']}")
        for entry in repo["files"]:
            path = os.path.join(base, "snapshots", repo["revision"], *entry["path"].split("/"))
            if os.path.islink(path) or _hash_file(path, entry["size"]) != entry["sha256"]:
                raise Refused(f"sha256 mismatch: {repo['repo']}/{entry['path']}")
            count += 1
    return count


def fetch(doc: dict, digest: str, root: str) -> int:
    if os.path.lexists(root):
        raise Refused("output exists")
    staging = root + ".partial"
    shutil.rmtree(staging, ignore_errors=True)
    os.makedirs(staging)
    for repo in doc["repos"]:
        base = os.path.join(staging, "hub", folder(repo["repo"]))
        os.makedirs(os.path.join(base, "refs"))
        with open(os.path.join(base, "refs", "main"), "x", encoding="ascii") as ref:
            ref.write(repo["revision"])
        for entry in repo["files"]:
            target = os.path.join(base, "snapshots", repo["revision"], *entry["path"].split("/"))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            url = f"https://huggingface.co/{repo['repo']}/resolve/{repo['revision']}/{entry['path']}"
            _download(url, target, entry["size"], entry["sha256"])
    with open(os.path.join(staging, STAMP), "x", encoding="ascii") as stamp:
        stamp.write(digest)
    count = verify(doc, digest, staging)
    os.rename(staging, root)
    return count


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 2 and argv[0] == "digest":
            print(load(argv[1])[1])
            return 0
        if len(argv) == 3 and argv[0] in ("fetch", "verify"):
            doc, digest = load(argv[1])
            count = (fetch if argv[0] == "fetch" else verify)(doc, digest, argv[2])
            print(f"F05 models: {argv[0]} ok ({count} files, manifest {digest})")
            return 0
    except (Refused, OSError, ValueError) as error:
        print(f"F05 models: {error}", file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
