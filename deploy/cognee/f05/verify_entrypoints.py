"""Build-time check of entrypoints.json against the files inside the image (#576 B1). Stdlib only.

    verify_entrypoints.py pristine ENTRYPOINTS ROOT   # before retrieval.patch: hashes, symbols, call sites
    verify_entrypoints.py patched ENTRYPOINTS ROOT    # after: patched hashes, hook lines, untouched files
    verify_entrypoints.py imports ENTRYPOINTS         # under the runtime environment: modules resolve to ROOT

Exit status is non-zero on the first mismatch, which fails `docker build`. The mirror copies under
`mirror_roots` must be byte-identical to ROOT or absent; a silent fallback to an unpatched copy is a failure.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import pathlib
import sys


def fail(message: str) -> None:
    print(f"F05 entrypoints: {message}", file=sys.stderr)
    sys.exit(1)


def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def symbols(path: pathlib.Path) -> dict[str, int]:
    found: dict[str, int] = {}

    def walk(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = prefix + child.name
                found.setdefault(name, child.lineno)
                walk(child, name + ".")
            else:
                walk(child, prefix)

    walk(ast.parse(path.read_text(encoding="utf-8")), "")
    return found


def line(path: pathlib.Path, number: int) -> str:
    lines = path.read_text(encoding="utf-8").splitlines()
    return lines[number - 1].strip() if 0 < number <= len(lines) else ""


def check_mirrors(spec: dict, root: pathlib.Path) -> None:
    for mirror in spec["mirror_roots"]:
        base = pathlib.Path(mirror)
        for relative in spec["files"]:
            copy = base / relative
            if copy.exists() and digest(copy) != digest(root / relative):
                fail(f"mirror {copy} differs from {root / relative}")


def pristine(spec: dict, root: pathlib.Path) -> None:
    for relative, pins in spec["files"].items():
        path = root / relative
        if not path.is_file():
            fail(f"missing {path}")
        if digest(path) != pins["pristine"]:
            fail(f"pristine hash mismatch: {relative}")
    for entry in spec["symbols"]:
        found = symbols(root / entry["file"]).get(entry["symbol"])
        if found != entry["line"]:
            fail(f"symbol {entry['file']}:{entry['symbol']} at {found}, expected {entry['line']}")
    for site in spec["call_sites"]:
        if line(root / site["file"], site["line"]) != site["text"]:
            fail(f"call site {site['file']}:{site['line']} does not read {site['text']!r}")
    check_mirrors(spec, root)


def patched(spec: dict, root: pathlib.Path) -> None:
    for relative, pins in spec["files"].items():
        expected = pins.get("patched", pins["pristine"])
        if digest(root / relative) != expected:
            fail(f"patched hash mismatch: {relative}")
    for hook in spec["hooks"]:
        if line(root / hook["file"], hook["patched_line"]) != hook["text"]:
            fail(f"hook {hook['file']}:{hook['patched_line']} does not read {hook['text']!r}")
    for mode, entry in spec["modes"].items():
        if not entry.get("backend_operation") or not entry.get("first_protected_read") or not entry.get("fallbacks"):
            fail(f"mode {mode} is not fully mapped")
        observed = entry.get("observed_reads")
        read_ops = spec["recorder"]["read_ops"]
        steps = [observed.get("first")] + list(observed.get("then", [])) + list(observed.get("absent", [])) \
            if isinstance(observed, dict) else [None]
        if not all(isinstance(step, list) and (len(step) == 2 or step == ["KuzuSubprocessSession", 12, "document_chunk_nodes"]) and step[1] in read_ops.get(step[0], []) for step in steps):
            fail(f"mode {mode} observed_reads names an op that is not a recorder read op")
    check_mirrors(spec, root)


def imports(spec: dict) -> None:
    root = pathlib.Path(spec["import_root"]).resolve()
    modules = {relative[:-3].replace("/", ".") for relative in spec["files"]}
    for name in sorted(modules):
        found = importlib.util.find_spec(name)
        origin = pathlib.Path(found.origin).resolve() if found and found.origin else None
        if origin is None or root not in origin.parents:
            fail(f"{name} resolves to {origin}, not under {root}")
    for name in ("gogo_f05.gate", "gogo_f05.recorder", "gogo_f05.verify_token", "asyncpg", "cryptography", "uvicorn"):
        if importlib.util.find_spec(name) is None:
            fail(f"runtime dependency {name} is missing")


def main(argv: list[str]) -> None:
    if len(argv) < 2 or argv[0] not in ("pristine", "patched", "imports"):
        fail("usage: verify_entrypoints.py pristine|patched ENTRYPOINTS ROOT | imports ENTRYPOINTS")
    spec = json.loads(pathlib.Path(argv[1]).read_text(encoding="utf-8"))
    if spec.get("version") != 1 or spec.get("release") != "1.6.10":
        fail("unexpected entrypoints.json version or release")
    if argv[0] == "imports":
        imports(spec)
    else:
        if len(argv) != 3:
            fail("ROOT required")
        (pristine if argv[0] == "pristine" else patched)(spec, pathlib.Path(argv[2]))
    print(f"F05 entrypoints: {argv[0]} ok")


if __name__ == "__main__":
    main(sys.argv[1:])
