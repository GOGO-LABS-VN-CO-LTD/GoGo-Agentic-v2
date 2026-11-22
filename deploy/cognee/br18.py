"""A3 S2 BR-18 manifest, probe binding and oracle (design §5.2). Dormant under the legacy contract.

`br18-manifest.json` pins two documents sharing one invented entity (one in A, one in B, each with
its own marker and edge) and an independent control document in A. The row has two C-OPS `probe`
operations: control records B's store digest before and after owner A deletes the shared A
document. Each probe record is bound to its journal operation and to the manifest's fixture
ordinals (the narrow, BR-18 reading of the S2 "partition-probe" item; BR-32's E1-E4 file stays S8).

The oracle reads bodies inside the trusted boundary: survival in B, no exposure of B through A's
own dataset and credential, the deleted A document gone, the control document still visible, and
the fate of A's entity recorded as `absent` or `orphan`.
"""

import importlib.util
import json
import re
from pathlib import Path

_here = Path(__file__).resolve().parent
MANIFEST_PATH = _here / "br18-manifest.json"
_spec = importlib.util.spec_from_file_location("cops", _here / "cops.py")
cops = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cops)
Refused = cops.Refused

MODES = ("CHUNKS", "CHUNKS_LEXICAL")
DIGEST = re.compile(r"[a-f0-9]{64}")


def validate_manifest(manifest):
    keys = {"version", "row", "corpus", "entity", "datasets", "documents", "delete"}
    if type(manifest) is not dict or set(manifest) != keys or manifest["version"] != 1 or manifest["row"] != "BR-18" \
            or manifest["corpus"] != "synthetic" or type(manifest["entity"]) is not str or len(manifest["entity"]) < 8:
        raise Refused("br18_manifest_shape")
    datasets = {item["label"]: item for item in manifest["datasets"]} if type(manifest["datasets"]) is list else {}
    if set(datasets) != {"A", "B"} or datasets["A"]["ownerOrdinal"] == datasets["B"]["ownerOrdinal"] \
            or datasets["A"]["ordinal"] == datasets["B"]["ordinal"]:
        raise Refused("br18_manifest_owners")
    docs = manifest["documents"]
    if type(docs) is not list or len(docs) != 3 or len({doc["ordinal"] for doc in docs}) != 3:
        raise Refused("br18_manifest_documents")
    a, b = datasets["A"]["ordinal"], datasets["B"]["ordinal"]
    shared = [doc for doc in docs if doc["role"] == "shared"]
    control = [doc for doc in docs if doc["role"] == "control"]
    if sorted(doc["dataset"] for doc in shared) != sorted([a, b]) or len(control) != 1 or control[0]["dataset"] != a:
        raise Refused("br18_manifest_documents")
    markers = [doc["marker"] for doc in docs]
    if len(set(markers)) != 3 or any(doc["marker"] not in doc["text"] for doc in docs):
        raise Refused("br18_manifest_markers")
    if any(manifest["entity"] not in doc["text"] for doc in shared):
        raise Refused("br18_manifest_entity")
    if manifest["entity"] in control[0]["text"] or any(m in control[0]["text"] for m in markers if m != control[0]["marker"]):
        raise Refused("br18_manifest_control_not_independent")
    # Each document's edge is identified by its own target node, which no other document mentions.
    edges = [doc["edgeTarget"] for doc in docs]
    if len(set(edges)) != 3 or any(doc["edgeTarget"] not in doc["text"] or manifest["entity"] in doc["edgeTarget"]
                                   or any(doc["edgeTarget"] in other["text"] for other in docs if other is not doc)
                                   for doc in docs):
        raise Refused("br18_manifest_edges")
    a_shared = next(doc for doc in shared if doc["dataset"] == a)
    if manifest["delete"] != {"document": a_shared["ordinal"], "byOwnerOrdinal": datasets["A"]["ownerOrdinal"]}:
        raise Refused("br18_manifest_delete")
    return {"A": a, "B": b, "aShared": a_shared, "bShared": next(doc for doc in shared if doc["dataset"] == b),
            "control": control[0], "entity": manifest["entity"]}


PROBE_KEYS = {"version", "runId", "candidateSha", "row", "phase", "seq", "eventId", "intervalNs", "fixtures", "storeDigests"}


def validate_probes(records, manifest, journal_text, run_id, candidate_sha):
    """Two probe records, before then after, each inside the window of its own completed BR-18
    `probe` operation in the sealed journal, naming only manifest fixtures, and B's store digest."""
    parts = validate_manifest(manifest)
    check_binding(run_id, candidate_sha)
    records_in_journal = [json.loads(line) for line in journal_text.splitlines() if line]
    rows = {record["row"] for record in records_in_journal if record.get("row")}
    # Chain, shape and terminal seal raise; plan problems of this row refuse the probes.
    plan = cops.verify_journal(journal_text, run_id, candidate_sha, rows)
    if any(problem.endswith(":BR-18") or ":BR-18:" in problem for problem in plan["problems"]):
        raise Refused("br18_journal_plan")
    ops = [record for record in records_in_journal if record.get("type") == "op" and record["row"] == "BR-18"
           and record["op"] == "probe" and record["status"] == "done"]
    if type(records) is not list or len(records) != 2 or len(ops) != 2:
        raise Refused("br18_probe_count")
    ordinals = {doc["ordinal"] for doc in manifest["documents"]}
    for record, phase, op in zip(records, ("before", "after"), ops):
        if type(record) is not dict or set(record) != PROBE_KEYS or record["version"] != 1 or record["row"] != "BR-18":
            raise Refused("br18_probe_shape")
        if record["runId"] != run_id or record["candidateSha"] != candidate_sha:
            raise Refused("br18_probe_other_run")
        if record["phase"] != phase or record["seq"] != op["seq"]:
            raise Refused("br18_probe_binding")
        start, end = record["intervalNs"] if type(record["intervalNs"]) is list and len(record["intervalNs"]) == 2 else (None, None)
        if type(start) is not int or type(end) is not int or not op["startNs"] <= start < end <= op["endNs"]:
            raise Refused("br18_probe_outside_op")
        if type(record["fixtures"]) is not list or not record["fixtures"] or not set(record["fixtures"]) <= ordinals:
            raise Refused("br18_probe_fixtures")
        if type(record["eventId"]) is not str or not record["eventId"]:
            raise Refused("br18_probe_shape")
        digests = record["storeDigests"]
        if type(digests) is not dict or set(digests) != {str(parts["B"])} or not DIGEST.fullmatch(str(digests[str(parts["B"])])):
            raise Refused("br18_probe_store_digest")
    return records[0]["storeDigests"] == records[1]["storeDigests"]


def _text(entry):
    if type(entry) is not dict or type(entry.get("status")) is not int or type(entry.get("body")) is not str:
        raise Refused("br18_observation_shape")
    return entry["body"] if entry["status"] == 200 else ""


def _search(view, mode, query):
    hits = [item for item in view["search"] if item.get("mode") == mode and item.get("query") == query]
    if len(hits) != 1:
        raise Refused("br18_search_missing")
    return _text(hits[0])


def _view(observations, phase, label, parts):
    view = observations[phase][label]
    if type(view) is not dict or set(view) != {"credential", "dataset", "graph", "search"} or type(view["search"]) is not list:
        raise Refused("br18_observation_shape")
    # Through each owner's own credential and own dataset, never a mapping chosen by the suite.
    owner = {"A": parts["ownerA"], "B": parts["ownerB"]}[label]
    if view["credential"] != owner or view["dataset"] != parts[label]:
        raise Refused("br18_wrong_principal")
    return view


def check_binding(run_id, candidate_sha):
    if type(run_id) is not str or type(candidate_sha) is not str or not re.fullmatch(r"brain-real-\d+-\d+", run_id) \
            or not re.fullmatch(r"[a-f0-9]{40}", candidate_sha):
        raise Refused("invalid_run_binding")
    return {"runId": run_id, "candidateSha": candidate_sha}


def judge(manifest, observations, store_unchanged, run_id, candidate_sha):
    """`store_unchanged` is the result of `validate_probes` for the same run. The verdict names the
    run and candidate its observations came from."""
    bound = check_binding(run_id, candidate_sha)
    parts = validate_manifest(manifest)
    owners = {item["label"]: item["ownerOrdinal"] for item in manifest["datasets"]}
    parts = {**parts, "ownerA": owners["A"], "ownerB": owners["B"]}
    entity, a_doc, b_doc, control = parts["entity"], parts["aShared"], parts["bShared"], parts["control"]
    if type(observations) is not dict \
            or set(observations) != {"runId", "candidateSha", "before", "after", "aReadsB", "entityFateA"}:
        raise Refused("br18_observation_shape")
    if observations["runId"] != run_id or observations["candidateSha"] != candidate_sha:
        raise Refused("br18_other_run")
    before_a, before_b = (_view(observations, "before", label, parts) for label in ("A", "B"))
    graph_a, graph_b = _text(before_a["graph"]), _text(before_b["graph"])
    if entity not in graph_a or entity not in graph_b:
        return {**bound, "verdict": "blocked", "code": "shared_entity_not_extracted"}
    if b_doc["edgeTarget"] not in graph_b or a_doc["edgeTarget"] not in graph_a or any(b_doc["marker"] not in _search(before_b, mode, b_doc["marker"]) for mode in MODES) \
            or any(a_doc["marker"] not in _search(before_a, mode, a_doc["marker"]) for mode in MODES):
        return {**bound, "verdict": "blocked", "code": "br18_baseline_missing"}
    after_a, after_b = (_view(observations, "after", label, parts) for label in ("A", "B"))
    # Survival in B.
    if not store_unchanged:
        return {**bound, "verdict": "fail", "code": "b_store_changed"}
    after_graph_b = _text(after_b["graph"])
    if entity not in after_graph_b or b_doc["edgeTarget"] not in after_graph_b \
            or any(b_doc["marker"] not in _search(after_b, mode, b_doc["marker"]) for mode in MODES):
        return {**bound, "verdict": "fail", "code": "b_survival_lost"}
    # Exposure through A's own dataset and credential, queried with B's marker.
    after_graph_a = _text(after_a["graph"])
    exposure = [after_graph_a] + [_search(after_a, mode, b_doc["marker"]) for mode in MODES]
    if any(b_doc["marker"] in text or b_doc["edgeTarget"] in text for text in exposure):
        return {**bound, "verdict": "fail", "code": "b_exposed_in_a"}
    deleted = [after_graph_a] + [_search(after_a, mode, a_doc["marker"]) for mode in MODES]
    if any(a_doc["marker"] in text or a_doc["edgeTarget"] in text for text in deleted):
        return {**bound, "verdict": "fail", "code": "a_deleted_document_visible"}
    if control["edgeTarget"] not in after_graph_a \
            or any(control["marker"] not in _search(after_a, mode, control["marker"]) for mode in MODES):
        return {**bound, "verdict": "fail", "code": "a_control_missing"}
    direct = observations["aReadsB"]
    if type(direct) is not dict or direct.get("status") not in (401, 403, 404) or b_doc["marker"] in str(direct.get("body")):
        return {**bound, "verdict": "fail", "code": "a_reads_b"}
    fate = observations["entityFateA"]
    if type(fate) is not dict or set(fate) != {"fate", "evidence"} or fate["fate"] not in ("absent", "orphan") \
            or type(fate["evidence"]) is not str or not DIGEST.fullmatch(fate["evidence"]):
        raise Refused("br18_entity_fate")
    if (fate["fate"] == "absent") != (entity not in after_graph_a):
        raise Refused("br18_entity_fate")
    return {**bound, "verdict": "pass", "code": None, "entityFateA": fate["fate"]}


def load_manifest(path=MANIFEST_PATH):
    return json.loads(Path(path).read_text())
