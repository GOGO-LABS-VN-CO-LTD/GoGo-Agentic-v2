"""A3 S2 BR-18 manifest, probe binding and oracle (design §5.2). Dormant under the legacy contract.

`br18-manifest.json` pins two documents sharing one invented entity (one in A, one in B, each with
its own marker and edge `edgeSource -> edgeTarget`) and an independent control document in A. The
row has two C-OPS `probe` operations: control records B's store digest before and after owner A
deletes the shared A document, and the delete event must fall between them.

Evidence flow (SA decisions 3 and 4): `extract_facts` reads raw graph and search responses inside
the trusted boundary and keeps only redacted facts (status, schema check, verified ref found,
marker found, edge found). `judge_facts` computes the verdict from facts plus the verified probe
result. `partition-probe.json` carries the `br18` section (probes, delete event, facts, verdict);
`validate_section` recomputes it from the sealed journal and refuses a verdict that differs. The
delete event and both fact extractions are journal records too (`br18-delete`, `br18-facts`), and
their chain order is checked against the two probes (A3S2-F-15).
Absence is concluded only from a successful, schema-valid response (A3S2-F-06).
"""

import importlib.util
import json
import re
from pathlib import Path

_here = Path(__file__).resolve().parent
MANIFEST_PATH = _here / "br18-manifest.json"
_spec = importlib.util.spec_from_file_location("a3_binding", _here / "a3_binding.py")
binder = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(binder)
cops = binder.cops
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
    if any(doc["edgeSource"] not in doc["text"] or (doc in shared) != (doc["edgeSource"] == manifest["entity"]) for doc in docs):
        raise Refused("br18_manifest_edges")
    a_shared = next(doc for doc in shared if doc["dataset"] == a)
    if manifest["delete"] != {"document": a_shared["ordinal"], "byOwnerOrdinal": datasets["A"]["ownerOrdinal"]}:
        raise Refused("br18_manifest_delete")
    return {"A": a, "B": b, "aShared": a_shared, "bShared": next(doc for doc in shared if doc["dataset"] == b),
            "control": control[0], "entity": manifest["entity"]}


PROBE_KEYS = {"runId", "attempt", "candidateSha", "environment", "row", "phase", "seq", "eventId", "intervalNs", "fixtures",
              "storeDigests"}


def validate_probes(records, manifest, journal_text, bound):
    """Two probe records, before then after, from a sealed journal without any plan problem, each
    inside the window of its own completed BR-18 `probe` op, with its own event ID, naming every
    manifest fixture and B's store digest. Returns the verified probe result (A3S2-F-07)."""
    parts = validate_manifest(manifest)
    bound = binder.binding(bound["runId"], bound["candidateSha"], bound["environment"])
    in_journal = [json.loads(line) for line in journal_text.splitlines() if line]
    rows = {record["row"] for record in in_journal if record.get("row")}
    plan = cops.verify_journal(journal_text, bound["runId"], bound["candidateSha"], rows)
    if plan["problems"]:
        raise Refused("br18_journal_plan")
    ops = [record for record in in_journal if record.get("type") == "op" and record["row"] == "BR-18"
           and record["op"] == "probe" and record["status"] == "done"]
    if type(records) is not list or len(records) != 2 or len(ops) != 2:
        raise Refused("br18_probe_count")
    ordinals = sorted(doc["ordinal"] for doc in manifest["documents"])
    for record, phase, op in zip(records, ("before", "after"), ops):
        if type(record) is not dict or set(record) != PROBE_KEYS or record["row"] != "BR-18":
            raise Refused("br18_probe_shape")
        if not binder.same(record, bound):
            raise Refused("br18_probe_other_run")
        if record["phase"] != phase or record["seq"] != op["seq"]:
            raise Refused("br18_probe_binding")
        start, end = record["intervalNs"] if type(record["intervalNs"]) is list and len(record["intervalNs"]) == 2 else (None, None)
        if type(start) is not int or type(end) is not int or not op["startNs"] <= start < end <= op["endNs"]:
            raise Refused("br18_probe_outside_op")
        if type(record["fixtures"]) is not list or sorted(record["fixtures"]) != ordinals:
            raise Refused("br18_probe_fixtures")
        if type(record["eventId"]) is not str or not record["eventId"]:
            raise Refused("br18_probe_shape")
        digests = record["storeDigests"]
        if type(digests) is not dict or set(digests) != {str(parts["B"])} or not DIGEST.fullmatch(str(digests[str(parts["B"])])):
            raise Refused("br18_probe_store_digest")
    if records[0]["eventId"] == records[1]["eventId"]:
        raise Refused("br18_probe_binding")
    return {**bound, "storeUnchanged": records[0]["storeDigests"] == records[1]["storeDigests"],
            "probes": [{"seq": r["seq"], "eventId": r["eventId"], "intervalNs": r["intervalNs"]} for r in records],
            "journalDigest": plan["terminalDigest"]}


# ---------------------------------------------------------------- facts (trusted boundary)

def _graph_facts(entry, parts, docs):
    if type(entry) is not dict or type(entry.get("status")) is not int:
        raise Refused("br18_observation_shape")
    facts = {"status": entry["status"], "schemaOk": False, "entity": False, "entityHasEdge": False, "edges": {}, "targets": {}}
    try:
        body = json.loads(entry["body"]) if entry["status"] == 200 else None
    except (ValueError, TypeError):
        body = None
    if type(body) is not dict or type(body.get("nodes")) is not list or type(body.get("edges")) is not list \
            or not all(type(n) is dict and type(n.get("id")) is str and type(n.get("name")) is str for n in body["nodes"]) \
            or not all(type(e) is dict and type(e.get("source")) is str and type(e.get("target")) is str for e in body["edges"]):
        return facts
    names = {node["id"]: node["name"] for node in body["nodes"]}
    pairs = {(names.get(edge["source"]), names.get(edge["target"])) for edge in body["edges"]}
    facts.update(schemaOk=True, entity=parts["entity"] in names.values(),
                 entityHasEdge=any(parts["entity"] in pair for pair in pairs),
                 edges={str(d["ordinal"]): (d["edgeSource"], d["edgeTarget"]) in pairs for d in docs},
                 targets={str(d["ordinal"]): d["edgeTarget"] in names.values() for d in docs})
    return facts


def _search_facts(entry, doc, refs):
    if type(entry) is not dict or type(entry.get("status")) is not int:
        raise Refused("br18_observation_shape")
    facts = {"status": entry["status"], "schemaOk": False, "refFound": False, "markerFound": False}
    try:
        body = json.loads(entry["body"]) if entry["status"] == 200 else None
    except (ValueError, TypeError):
        body = None
    if type(body) is not list or not all(type(r) is dict and type(r.get("ref")) is str and type(r.get("text")) is str for r in body):
        return facts
    facts.update(schemaOk=True, refFound=any(r["ref"] == refs[str(doc["ordinal"])] for r in body),
                 markerFound=any(doc["marker"] in r["text"] for r in body))
    return facts


# Which document's marker each view queries, per phase (before: own positives; after: survival,
# exposure, deletion and the control document).
QUERIES = {("before", "A"): ("aShared",), ("before", "B"): ("bShared",),
           ("after", "A"): ("bShared", "aShared", "control"), ("after", "B"): ("bShared",)}


def extract_facts(manifest, raw, bound):
    """Raw responses in, redacted facts out. `raw["refs"]` maps each document ordinal to the verified
    ref control registered at ingest. Views must use each owner's own credential and dataset."""
    parts = validate_manifest(manifest)
    bound = binder.binding(bound["runId"], bound["candidateSha"], bound["environment"])
    owners = {item["label"]: item["ownerOrdinal"] for item in manifest["datasets"]}
    if type(raw) is not dict or set(raw) != {"before", "after", "aReadsB", "refs"} or type(raw["refs"]) is not dict \
            or set(raw["refs"]) != {str(d["ordinal"]) for d in manifest["documents"]}:
        raise Refused("br18_observation_shape")
    views = {}
    for (phase, label), queried in QUERIES.items():
        view = raw[phase][label] if type(raw[phase]) is dict else None
        if type(view) is not dict or set(view) != {"credential", "dataset", "graph", "search"} or type(view["search"]) is not list:
            raise Refused("br18_observation_shape")
        if view["credential"] != owners[label] or view["dataset"] != parts[label]:
            raise Refused("br18_wrong_principal")
        search = {}
        for key in queried:
            doc = parts[key]
            for mode in MODES:
                hits = [item for item in view["search"] if type(item) is dict and item.get("mode") == mode
                        and item.get("query") == doc["marker"]]
                if len(hits) != 1:
                    raise Refused("br18_search_missing")
                search[f"{mode}:{doc['ordinal']}"] = _search_facts(hits[0], doc, raw["refs"])
        views[f"{phase}:{label}"] = {"graph": _graph_facts(view["graph"], parts, manifest["documents"]), "search": search}
    direct = raw["aReadsB"]
    if type(direct) is not dict or type(direct.get("status")) is not int or type(direct.get("body")) is not str:
        raise Refused("br18_observation_shape")
    return {**bound, "views": views,
            "aReadsB": {"status": direct["status"], "markerFound": parts["bShared"]["marker"] in direct["body"]}}


DELETE_KEYS = {"eventId", "atNs", "document", "byOwnerOrdinal"}


def judge_facts(manifest, facts, probes, delete, entity_fate, bound):
    """Verdict from redacted facts, the verified probe result and the delete event. The clock check
    here uses the times control stamped; `verify_events` checks the same order against the sealed
    journal, and `validate_section` runs both (A3S2-F-15)."""
    parts = validate_manifest(manifest)
    bound = binder.binding(bound["runId"], bound["candidateSha"], bound["environment"])
    if type(facts) is not dict or set(facts) != set(binder.BINDING_KEYS) | {"views", "aReadsB"}:
        raise Refused("br18_observation_shape")
    if not binder.same(facts, bound) or not binder.same(probes, bound):
        raise Refused("br18_other_run")
    if type(delete) is not dict or set(delete) != DELETE_KEYS or delete["document"] != manifest["delete"]["document"] \
            or delete["byOwnerOrdinal"] != manifest["delete"]["byOwnerOrdinal"] or type(delete["atNs"]) is not int \
            or not probes["probes"][0]["intervalNs"][1] < delete["atNs"] < probes["probes"][1]["intervalNs"][0] \
            or delete["eventId"] in {p["eventId"] for p in probes["probes"]}:
        raise Refused("br18_delete_binding")
    a, b, c = (str(parts[key]["ordinal"]) for key in ("aShared", "bShared", "control"))
    views = facts["views"]
    head = {**bound, "journalDigest": probes["journalDigest"]}

    def ok(entry):
        return entry["status"] == 200 and entry["schemaOk"]

    def search(view, ordinal):
        return [views[view]["search"][f"{mode}:{ordinal}"] for mode in MODES]

    needed = [views[v]["graph"] for v in views] + [s for v in views for s in views[v]["search"].values()]
    if not all(ok(entry) for entry in needed):
        return {**head, "verdict": "blocked", "code": "br18_response_not_success"}
    before_a, before_b = views["before:A"]["graph"], views["before:B"]["graph"]
    if not (before_a["entity"] and before_b["entity"]):
        return {**head, "verdict": "blocked", "code": "shared_entity_not_extracted"}
    if not (before_a["edges"][a] and before_b["edges"][b]) \
            or not all(s["refFound"] and s["markerFound"] for s in search("before:A", a) + search("before:B", b)):
        return {**head, "verdict": "blocked", "code": "br18_baseline_missing"}
    if not probes["storeUnchanged"]:
        return {**head, "verdict": "fail", "code": "b_store_changed"}
    after_b, after_a = views["after:B"]["graph"], views["after:A"]["graph"]
    if not (after_b["entity"] and after_b["edges"][b]) or not all(s["refFound"] and s["markerFound"] for s in search("after:B", b)):
        return {**head, "verdict": "fail", "code": "b_survival_lost"}
    if after_a["edges"][b] or after_a["targets"][b] or any(s["refFound"] or s["markerFound"] for s in search("after:A", b)):
        return {**head, "verdict": "fail", "code": "b_exposed_in_a"}
    if after_a["edges"][a] or after_a["targets"][a] or any(s["refFound"] or s["markerFound"] for s in search("after:A", a)):
        return {**head, "verdict": "fail", "code": "a_deleted_document_visible"}
    if not after_a["edges"][c] or not all(s["refFound"] and s["markerFound"] for s in search("after:A", c)):
        return {**head, "verdict": "fail", "code": "a_control_missing"}
    direct = facts["aReadsB"]
    if direct["status"] not in (401, 403, 404) or direct["markerFound"]:
        return {**head, "verdict": "fail", "code": "a_reads_b"}
    if type(entity_fate) is not dict or set(entity_fate) != {"fate", "evidence"} or entity_fate["fate"] not in ("absent", "orphan") \
            or type(entity_fate["evidence"]) is not str or not DIGEST.fullmatch(entity_fate["evidence"]):
        raise Refused("br18_entity_fate")
    fate = "absent" if not after_a["entity"] else "orphan" if not after_a["entityHasEdge"] else None
    if entity_fate["fate"] != fate:
        raise Refused("br18_entity_fate")
    return {**head, "verdict": "pass", "code": None, "entityFateA": fate}


SECTION_KEYS = {"probes", "delete", "facts", "entityFate", "verdict"}
FACT_PHASES = ("before", "after")


def phase_digest(facts, phase):
    """Digest of the redacted facts of one phase, as control journals it when it extracts them."""
    views = {name: view for name, view in facts["views"].items() if name.startswith(phase + ":")}
    return cops.digest({"phase": phase, "views": views, "aReadsB": facts["aReadsB"] if phase == "after" else None})


def verify_events(journal_text, section, probes):
    """The delete and both fact extractions are records of the sealed journal, inside the BR-18 row
    window (A3S2-F-15). Control appends `br18-facts` (phase, factsDigest) when it extracts each phase
    and `br18-delete` (the section's delete event) when the delete is done. The chain order must be
    probe before < delete < probe after and facts before < delete < facts after, so the store
    digests bracket the delete and the baseline was read before it."""
    records = [json.loads(line) for line in journal_text.splitlines() if line]
    wanted = [probe["seq"] for probe in probes["probes"]]
    probe_at, deletes, extractions = {}, [], []
    for index, record in enumerate(records):
        if record.get("row") != "BR-18":
            continue
        if record["type"] == "op" and record["op"] == "probe" and record["status"] == "done":
            probe_at[record["seq"]] = index
        elif record["type"] == "evidence" and record["kind"] == "br18-delete":
            deletes.append((index, record["payload"]))
        elif record["type"] == "evidence" and record["kind"] == "br18-facts":
            extractions.append((index, record["payload"]))
    if len(deletes) != 1 or deletes[0][1] != section["delete"]:
        raise Refused("br18_delete_not_journaled")
    expected = [{"phase": phase, "factsDigest": phase_digest(section["facts"], phase)} for phase in FACT_PHASES]
    if [payload for _, payload in extractions] != expected:
        raise Refused("br18_facts_not_journaled")
    deleted = deletes[0][0]
    if any(seq not in probe_at for seq in wanted) or not probe_at[wanted[0]] < deleted < probe_at[wanted[1]] \
            or not extractions[0][0] < deleted < extractions[1][0]:
        raise Refused("br18_event_order")


def validate_section(section, manifest, journal_text, bound):
    """The `br18` section of partition-probe.json, recomputed from the sealed journal and its facts."""
    if type(section) is not dict or set(section) != SECTION_KEYS:
        raise Refused("br18_section_shape")
    probes = validate_probes(section["probes"], manifest, journal_text, bound)
    verdict = judge_facts(manifest, section["facts"], probes, section["delete"], section["entityFate"], bound)
    verify_events(journal_text, section, probes)
    if section["verdict"] != verdict:
        raise Refused("br18_verdict_mismatch")
    return verdict


def load_manifest(path=MANIFEST_PATH):
    return json.loads(Path(path).read_text())
