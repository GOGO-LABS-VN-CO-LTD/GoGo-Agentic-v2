"""A3 S5 · glibc Node 22.22.2 linux/arm64 offline bundle verifier (design §3.1, §6.1; Owner D-1). Dormant.

Control verifies the bytes before anything uses them:
1. The pin record (`a3-pins.json`) must carry the bundle SHA-256 and the lockfile SHA-256. A missing
   pin is refused, never defaulted: G0 measures and signs the exact tuple.
2. The lockfile bytes and then the bundle tar bytes must match their pins, before the tar is opened.
3. The suite image facts control read inside the pinned image (`ldd --version`, `node --version`,
   platform) must name glibc, Node v22.22.2 and linux/arm64.
4. Every tar member must stay under `node_modules/`: no absolute path, no `..`, no device or FIFO; a
   hard link only to a regular file already in the archive (esbuild links its binary this way); a symlink
   only under a `.bin/` directory and only to a relative target inside the bundle.
5. Every non-optional lockfile package is present at its locked version, an optional one is absent or
   at its locked version, and no package directory exists that the lockfile does not list.
6. The Temporal native bridge for aarch64 glibc is present, is an ELF64 little-endian AArch64 shared
   object, needs `libc.so.6` and nothing musl, and its package version is the pinned one.
The receipt holds digests and counts only.
"""

import hashlib
import importlib.util
import json
import posixpath
import re
import struct
import tarfile
from pathlib import Path

_spec = importlib.util.spec_from_file_location("cops", Path(__file__).resolve().parent / "cops.py")
cops = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cops)
Refused = cops.Refused

DIGEST = re.compile(r"[a-f0-9]{64}")
BRIDGE = "node_modules/@temporalio/core-bridge/releases/aarch64-unknown-linux-gnu/index.node"
PACKAGE_DIR = re.compile(r"node_modules/(?:@[^/]+/)?[^/@][^/]*(?:/node_modules/(?:@[^/]+/)?[^/@][^/]*)*")
EM_AARCH64 = 0xB7
ET_DYN = 3
PT_LOAD, PT_DYNAMIC = 1, 2
DT_NULL, DT_NEEDED, DT_STRTAB = 0, 1, 5


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def elf_facts(data):
    """Machine and DT_NEEDED of an ELF64 little-endian shared object, from the bytes alone."""
    try:
        if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            raise Refused("bridge_not_elf64_le")
        e_type, machine = struct.unpack_from("<HH", data, 0x10)
        phoff, = struct.unpack_from("<Q", data, 0x20)
        phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
        loads, dynamic = [], None
        for index in range(phnum):
            p_type, _, offset, vaddr, _, filesz, _, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + index * phentsize)
            if p_type == PT_LOAD:
                loads.append((vaddr, offset, filesz))
            elif p_type == PT_DYNAMIC:
                dynamic = (offset, filesz)
        if dynamic is None:
            raise Refused("bridge_not_dynamic")
        entries = []
        for offset in range(dynamic[0], dynamic[0] + dynamic[1], 16):
            tag, value = struct.unpack_from("<qQ", data, offset)
            if tag == DT_NULL:
                break
            entries.append((tag, value))
        strtabs = [value for tag, value in entries if tag == DT_STRTAB]
        if len(strtabs) != 1:
            raise Refused("bridge_not_dynamic")
        base = next((strtabs[0] - vaddr + offset for vaddr, offset, size in loads if vaddr <= strtabs[0] < vaddr + size), None)
        if base is None:
            raise Refused("bridge_not_dynamic")
        needed = []
        for tag, value in entries:
            if tag == DT_NEEDED:
                end = data.index(b"\0", base + value)
                needed.append(data[base + value:end].decode("ascii"))
    except (struct.error, ValueError, IndexError, UnicodeDecodeError):
        raise Refused("bridge_elf_unreadable") from None
    return {"type": e_type, "machine": machine, "needed": needed}


def _pins(pins):
    suite = pins.get("suite") if type(pins) is dict else None
    bundle = suite.get("bundle") if type(suite) is dict else None
    if type(bundle) is not dict or set(bundle) != {"sha256", "lockSha256", "coreBridge"}:
        raise Refused("bundle_pin_shape")
    for key in ("sha256", "lockSha256"):
        if type(bundle[key]) is not str or not DIGEST.fullmatch(bundle[key]):
            raise Refused("bundle_pin_missing")
    return suite, bundle


def verify_image_facts(suite, facts):
    """What control read inside the pinned suite image. Never what the suite reports about itself."""
    if type(facts) is not dict or set(facts) != {"image", "platform", "ldd", "node"}:
        raise Refused("suite_image_facts_shape")
    if facts["image"] != suite["image"]:
        raise Refused("suite_image_not_pinned")
    if facts["platform"] != suite["platform"] or suite["platform"] != "linux/arm64":
        raise Refused("suite_platform_mismatch")
    ldd = facts["ldd"] if type(facts["ldd"]) is str else ""
    if "musl" in ldd.lower() or not re.search(r"\b(GLIBC|GNU libc)\b", ldd):
        raise Refused("suite_libc_not_glibc")
    if facts["node"] != suite["node"] or suite["node"] != "v22.22.2":
        raise Refused("suite_node_mismatch")


def _safe(name):
    return (name.startswith("node_modules/") or name.rstrip("/") == "node_modules") and not name.startswith("/") \
        and "\\" not in name and ".." not in name.split("/")


def _member_ok(member, regular):
    """`regular`: names of regular files already read from this archive."""
    name = member.name
    if not _safe(name):
        return False
    if member.isfile() or member.isdir():
        return True
    if member.islnk():
        # npm packages such as esbuild hard-link their platform binary over the JS shim at install time.
        # Only to a regular file this archive already holds, inside the bundle.
        return _safe(member.linkname) and member.linkname in regular
    if member.issym():
        parent = posixpath.dirname(name)
        if posixpath.basename(parent) != ".bin" or member.linkname.startswith("/"):
            return False
        target = posixpath.normpath(posixpath.join(parent, member.linkname))
        return target.startswith("node_modules/") and ".." not in target.split("/")
    return False  # device, FIFO, hard link elsewhere


def verify_bundle(tar_path, lock_path, pins, image_facts):
    suite, bundle = _pins(pins)
    verify_image_facts(suite, image_facts)
    lock_bytes = Path(lock_path).read_bytes()
    if hashlib.sha256(lock_bytes).hexdigest() != bundle["lockSha256"]:
        raise Refused("lockfile_digest_mismatch")
    if sha256_file(tar_path) != bundle["sha256"]:
        raise Refused("bundle_digest_mismatch")  # before the tar is opened
    try:
        lock = json.loads(lock_bytes)
        packages = lock["packages"]
    except (ValueError, KeyError, TypeError):
        raise Refused("lockfile_unreadable") from None
    locked = {key: value for key, value in packages.items() if key and type(value) is dict and not value.get("link")}
    found, names, regular, bridge = {}, set(), set(), None
    try:
        with tarfile.open(tar_path, "r:") as archive:
            for member in archive:
                if member.name in names:
                    raise Refused("bundle_duplicate_member")
                names.add(member.name)
                if not _member_ok(member, regular):
                    raise Refused("bundle_member_unsafe")
                if not member.isfile():
                    continue
                regular.add(member.name)
                directory = posixpath.dirname(member.name)
                if posixpath.basename(member.name) == "package.json" and PACKAGE_DIR.fullmatch(directory):
                    try:
                        found[directory] = json.loads(archive.extractfile(member).read()).get("version")
                    except (ValueError, AttributeError):
                        raise Refused("bundle_package_unreadable") from None
                if member.name == BRIDGE:
                    bridge = archive.extractfile(member).read()
    except tarfile.TarError:
        raise Refused("bundle_tar_unreadable") from None
    for key, entry in locked.items():
        if key not in found:
            if not entry.get("optional"):
                raise Refused("bundle_package_missing")
        elif found[key] != entry.get("version"):
            raise Refused("bundle_package_version_mismatch")
    if set(found) - set(locked):
        raise Refused("bundle_package_not_in_lock")
    if bridge is None:
        raise Refused("bridge_missing")
    facts = elf_facts(bridge)
    if facts["type"] != ET_DYN:
        raise Refused("bridge_not_shared_object")  # F-15: an ELF executable is not a native module
    if facts["machine"] != EM_AARCH64:
        raise Refused("bridge_not_aarch64")
    if "libc.so.6" not in facts["needed"] or any("musl" in name for name in facts["needed"]):
        raise Refused("bridge_not_glibc")
    bridge_package = "node_modules/@temporalio/core-bridge"
    if found.get(bridge_package) != bundle["coreBridge"] or locked.get(bridge_package, {}).get("version") != bundle["coreBridge"]:
        raise Refused("bridge_version_mismatch")
    return {"bundleSha256": bundle["sha256"], "lockSha256": bundle["lockSha256"], "members": len(names),
            "packages": len(found), "bridge": {"version": bundle["coreBridge"], "sha256": hashlib.sha256(bridge).hexdigest(),
                                               "machine": "aarch64", "libc": "glibc"}}
