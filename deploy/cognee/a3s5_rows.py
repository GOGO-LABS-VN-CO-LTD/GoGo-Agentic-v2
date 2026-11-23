"""A3 S5 · row validators for BR-02, BR-07, BR-10, BR-20 and BR-27 (design §3.2–§3.4, D-4, D-5 annex r4).

Dormant control. Each validator applies the design's verdict logic to a closed observation record
that control is to assemble from what it observed itself:
- the sealed C-OPS journal, re-verified here with cops.verify_journal; every fault window is taken
  from the journal's own operation times, never from free-standing numbers;
- the locked BR-20 manifest and the server start acks (temporal_scan), which bind every Activity to a
  workflow/run of the right row;
- server history facts (`history_facts`), the recorder, the server describe and the durable audit.
Only `history_facts` is an extractor in S5; the recorder/describe/audit extractors arrive with the S6
candidate. Nothing the suite reports about its own verdict, harness or counts is read. Vocabulary:
- `fail`: a measured assertion is wrong (a stop missing from the journal, a reused Worker identity,
  a broken turn link, a removed fence, an instruction marker outside the data section, material
  outside the frozen manifest, an audit record that disagrees with the decision).
- `blocked`: the proof is missing or the signed oracle does not apply (no join, inspect-only, awaiting
  redrive, the server-retry branch the annex did not sign, a boundary or window not shown, a
  non-production policy on the real lane, Temporal API limits not proven).
- `pass`: every assertion holds. A `pass` computed in a `unit` or `rehearsal` environment is reported
  as `blocked` (`not_real_environment`): only S11 on the real lane counts. `fail` is never softened,
  and a measured `fail` is reported before any missing proof (review-119 F-14).

Structural problems in the observation (unknown key, wrong type) raise `Refused`: the receipt is invalid.

Three BR-02 ordering branches are BLOCKED rather than FAIL (old Worker stopped after the recovery
pick-up, recovery picked up before the provider start, fault picked up outside the journaled outage):
the design prescribes the sequence but does not name a FAIL. Astra must confirm that disposition.
"""

import importlib.util
import json
import re
from pathlib import Path

_here = Path(__file__).resolve().parent


def _load(name):
    spec = importlib.util.spec_from_file_location(name, _here / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


binder = _load("a3_binding")
registry = _load("registry_bootstrap")
tscan = _load("temporal_scan")
cops = binder.cops
Refused = cops.Refused

DIGEST = re.compile(r"[a-f0-9]{64}")
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
# Production reasoning retry policy (annex: 3 attempts total, 2 s then 4 s, cap 10 s, 3 min).
PRODUCTION_RETRY = {"maximumAttempts": 3, "initialIntervalMs": 2000, "backoffCoefficient": 2,
                    "maximumIntervalMs": 10000, "scheduleToCloseMs": 180000}
# Annex D-5/r4: an upstream error at the route factory on the first activation after stop.
FACTORY_ERRORS = ("EAI_AGAIN", "ECONNREFUSED", "TimeoutError")
RECONCILE_FAILURE = "GOAL_REASONING_RECONCILIATION_REQUIRED"
# Temporal API operations the suite identity must be refused (design §3.1: no namespace/history admin).
SUITE_API_DENIALS = ("namespace-register", "namespace-update", "namespace-delete", "workflow-delete",
                     "workflow-reset", "history-delete", "operator-search-attributes", "start-undeclared-workflow")


class _Verdict(Exception):
    def __init__(self, verdict, code):
        super().__init__(code)
        self.verdict, self.code = verdict, code


def _fail(code):
    raise _Verdict("fail", code)


def _blocked(code):
    raise _Verdict("blocked", code)


def _shape(value, keys, code="observation_shape"):
    if type(value) is not dict or set(value) != set(keys):
        raise Refused(code)
    return value


def _int(value):
    if type(value) is not int or value < 0:
        raise Refused("observation_shape")
    return value


def _ident(value):
    if type(value) is not str or not IDENT.fullmatch(value):
        raise Refused("observation_shape")
    return value


def _finish(run, binding, environment, check):
    bound = binder.binding(run["runId"], run["candidateSha"], environment)
    if not binder.same(binding, bound):
        raise Refused("observation_other_run")
    try:
        check()
    except _Verdict as verdict:
        return {"verdict": verdict.verdict, "code": verdict.code, **{key: bound[key] for key in binder.BINDING_KEYS}}
    if environment["kind"] != "real":
        return {"verdict": "blocked", "code": "not_real_environment", **{key: bound[key] for key in binder.BINDING_KEYS}}
    return {"verdict": "pass", "code": None, **{key: bound[key] for key in binder.BINDING_KEYS}}


class _Gaps:
    """Missing proof is collected and reported only after every measured assertion ran (F-14)."""

    def __init__(self):
        self.codes = []

    def add(self, code):
        self.codes.append(code)

    def close(self):
        if self.codes:
            _blocked(self.codes[0])


# ------------------------------------------------------------------ journal and manifest

def _journal(journal, row, run):
    """Control re-verifies the sealed C-OPS journal (chain, seal, windows, per-row schedule). A plan
    problem naming this row is a FAIL of this row; a problem elsewhere is BLOCKED here; an integrity
    break raises. Returns the done operations of this row with their journaled start/end times."""
    _shape(journal, {"text", "plan"})
    if type(journal["text"]) is not str or type(journal["plan"]) is not list or row not in journal["plan"]:
        raise Refused("observation_shape")
    result = cops.verify_journal(journal["text"], run["runId"], run["candidateSha"], journal["plan"])
    if any(row in problem.split(":") for problem in result["problems"]):
        _fail(f"{row.lower().replace('-', '')}_control_ops_mismatch")
    if not result["valid"]:
        _blocked("journal_invalid")
    times = {}
    for line in journal["text"].splitlines():
        record = json.loads(line)
        if record["type"] == "op" and record["row"] == row and record["status"] == "done":
            times.setdefault(record["op"], []).append((record["startNs"], record["endNs"]))
    return {op: spans[0] for op, spans in times.items()}


def _row_runs(observation, row, run):
    """The (workflowId, runId) pairs control locked for this row and acknowledged from the server."""
    tscan.validate_manifest(observation["manifest"], run["runId"], run["candidateSha"])
    runs = tscan.validate_starts(observation["manifest"], observation["starts"])
    return {(workflow["workflowId"], runs[workflow["workflowId"]]) for workflow in observation["manifest"]["rows"][row]["workflows"]}


# ------------------------------------------------------------------ history facts

def history_facts(events, activity_id):
    """Facts for one Activity from server history (proto JSON as `historyToJSON` emits it):
    ActivityTaskScheduled by activityId, then Started and the close event by scheduledEventId. Started
    carries the attempt and the Worker identity that took the task."""
    def of(event, name):
        return event.get(name, {}) if type(event.get(name)) is dict else {}
    scheduled = [event for event in events if event.get("eventType") == "EVENT_TYPE_ACTIVITY_TASK_SCHEDULED"
                 and of(event, "activityTaskScheduledEventAttributes").get("activityId") == activity_id]
    if len(scheduled) != 1:
        return None
    scheduled_id = scheduled[0]["eventId"]
    started = close = None
    closes = {"EVENT_TYPE_ACTIVITY_TASK_COMPLETED": "completed", "EVENT_TYPE_ACTIVITY_TASK_FAILED": "failed",
              "EVENT_TYPE_ACTIVITY_TASK_TIMED_OUT": "timed_out", "EVENT_TYPE_ACTIVITY_TASK_CANCELED": "canceled"}
    for event in events:
        kind = event.get("eventType")
        attributes = next((value for key, value in event.items() if key.endswith("EventAttributes")), {})
        if attributes.get("scheduledEventId") != scheduled_id:
            continue
        if kind == "EVENT_TYPE_ACTIVITY_TASK_STARTED":
            started = (event, attributes)
        elif kind in closes:
            close = (event, attributes, closes[kind])
    info = close[1].get("failure", {}).get("applicationFailureInfo", {}) if close else {}
    return {"scheduledEventId": int(scheduled_id),
            "startedEventId": int(started[0]["eventId"]) if started else None,
            "closedEventId": int(close[0]["eventId"]) if close else None,
            "closeType": close[2] if close else None,
            "attempt": started[1].get("attempt") if started else None,
            "identity": started[1].get("identity") if started else None,
            "nonRetryable": info.get("nonRetryable") is True,
            "failureType": info.get("type")}


HISTORY_KEYS = {"scheduledEventId", "startedEventId", "closedEventId", "closeType", "attempt", "identity",
                "nonRetryable", "failureType"}
# `pickedUpAtNs`: when the named Worker identity received the Activity task, on control's monotonic
# clock (the journal's clock), from the recorder, the server describe or the durable audit. Never the
# history: the server writes ActivityTaskStarted only when a retried Activity closes (annex step 4).
ATTEMPT_KEYS = {"workflowId", "runId", "activityId", "attempt", "workerIdentity", "turnId", "deliveryId",
                "pickedUpAtNs", "history"}


def _attempt(entry, row_runs):
    _shape(entry, ATTEMPT_KEYS)
    for key in ("workflowId", "runId", "activityId", "workerIdentity", "turnId", "deliveryId"):
        _ident(entry[key])
    _int(entry["attempt"])
    _int(entry["pickedUpAtNs"])
    if entry["history"] is not None:
        _shape(entry["history"], HISTORY_KEYS)
    if (entry["workflowId"], entry["runId"]) not in row_runs:
        _fail("attempt_outside_row_manifest")  # F-02: an Activity of another row's workflow
    history = entry["history"]
    if history is not None and history["startedEventId"] is not None \
            and (history["attempt"] != entry["attempt"] or history["identity"] != entry["workerIdentity"]):
        _fail("history_attempt_mismatch")
    return entry


def _recovery_join(fault, reconcile, park, recovery, worker_stopped_at_ns, same_worker_allowed, row_runs, gaps):
    """Annex D-5/r4: same workflowId/runId of the row; the failed attempt has ActivityTaskStarted and
    ActivityTaskFailed nonRetryable; history shows inspect then reconcile after that failure and before
    a new reasoning Activity (other activityId) that runs the same logical turn; an optional park needs a
    named, authorized redrive with zero new reasoning Activities before it."""
    _attempt(fault, row_runs)
    _attempt(recovery, row_runs)
    _shape(reconcile, {"inspectEventId", "reconcileEventId"})
    if (fault["workflowId"], fault["runId"]) != (recovery["workflowId"], recovery["runId"]):
        _fail("recovery_run_changed")
    same_turn = (recovery["turnId"], recovery["deliveryId"]) == (fault["turnId"], fault["deliveryId"])
    fh, rh = fault["history"], recovery["history"]
    if recovery["activityId"] == fault["activityId"]:
        # F-13: only a server-proven retryable failure, attempt + 1, same turn, same scheduled event is the
        # unsigned server-retry branch the annex sends back to the Owner. Anything else is a measured error.
        if recovery["attempt"] != fault["attempt"] + 1 or not same_turn:
            _fail("recovery_activity_reused")
        if fh is None or rh is None:
            gaps.add("history_join_missing")
        elif fh["nonRetryable"] is False and fh["closeType"] == "failed" and rh["scheduledEventId"] == fh["scheduledEventId"]:
            gaps.add("oracle_change_required_server_retry")
        else:
            _fail("recovery_activity_reused")
        return
    if not same_turn:
        _fail("recovery_turn_link_broken")
    if fh is None or rh is None:
        gaps.add("history_join_missing")
    else:
        if fh["startedEventId"] is None or fh["closeType"] != "failed":
            gaps.add("history_join_missing")
        elif fh["nonRetryable"] is not True or fh["failureType"] != RECONCILE_FAILURE:
            _fail("fault_attempt_not_nonretryable")
        inspect, reconcile_id = reconcile["inspectEventId"], reconcile["reconcileEventId"]
        if inspect is None:
            gaps.add("reconcile_missing")
        elif reconcile_id is None:
            gaps.add("inspect_only")
        elif fh["closedEventId"] is None or not fh["closedEventId"] < _int(inspect) < _int(reconcile_id) < rh["scheduledEventId"]:
            _fail("recovery_order_violated")
        if rh["startedEventId"] is None:
            gaps.add("history_join_missing")
    if not same_worker_allowed:
        if recovery["workerIdentity"] == fault["workerIdentity"]:
            _fail("recovery_worker_identity_reused")
        if worker_stopped_at_ns is None:
            gaps.add("old_worker_stop_unobserved")
        elif _int(worker_stopped_at_ns) >= recovery["pickedUpAtNs"]:
            gaps.add("old_worker_stop_order_unproven")  # §3.2 step 5 sequence not shown (Astra to confirm)
    if park is not None:
        _shape(park, {"incidentId", "parkGeneration", "newActivitiesBeforeRedrive", "redrive"})
        if _int(park["newActivitiesBeforeRedrive"]) != 0:
            _fail("activity_before_redrive")
        if park["redrive"] is not None:
            redrive = _shape(park["redrive"], {"name", "actorAuthorized", "atNs"})
            if redrive["name"] != "redrive" or redrive["actorAuthorized"] is not True:
                _fail("redrive_unauthorized")
            if _int(redrive["atNs"]) >= recovery["pickedUpAtNs"]:
                _fail("activity_before_redrive")  # annex: zero new reasoning Activities before redrive
        if park["incidentId"] is None or park["parkGeneration"] is None:
            gaps.add("park_unrecorded")
        if park["redrive"] is None:
            gaps.add("awaiting_redrive")


def _within(at, after, before):
    return after < at < before


# ------------------------------------------------------------------ BR-02

BR02_KEYS = {"binding", "manifest", "starts", "journal", "workerStoppedAtNs", "policy", "baseline", "fault",
             "faultEffects", "reconcile", "park", "recovery", "recoveryEffects"}


def validate_br02(observation, run, environment):
    """Provider shutdown inside a durable Goal (§3.2, annex r4)."""
    o = _shape(observation, BR02_KEYS)

    def check():
        gaps = _Gaps()
        ops = _journal(o["journal"], "BR-02", run)
        row_runs = _row_runs(o, "BR-02", run)
        policy = _shape(o["policy"], {"production", "override", "effective"})
        if policy["production"] != PRODUCTION_RETRY:
            _fail("br02_production_policy_mismatch")
        if policy["effective"] != (policy["override"] if policy["override"] is not None else policy["production"]):
            _fail("br02_effective_policy_unexplained")
        if environment["kind"] == "real" and (policy["override"] is not None or policy["effective"] != PRODUCTION_RETRY):
            gaps.add("br02_non_production_policy")  # F-03: S11 runs the production policy
        baseline = _shape(o["baseline"], {"ref", "revision", "digest"})
        effects = _shape(o["faultEffects"], {"stage", "error", "receipts", "reason", "mapped", "notice", "rewarm",
                                             "countedSearch", "protectedReadsAfterFault", "fallback", "alternate",
                                             "plan", "dispatch", "modelLaunch"})
        fault, recovery = o["fault"], o["recovery"]
        _attempt(fault, row_runs)
        _attempt(recovery, row_runs)
        if effects["receipts"] != [] or effects["reason"] != "unavailable":
            _fail("br02_factory_result_mismatch")
        if effects["mapped"] != "policy_unavailable" or effects["notice"] != "context_recovery_required":
            _fail("br02_notice_mismatch")
        if _int(effects["rewarm"]) or _int(effects["countedSearch"]):
            _fail("br02_search_during_fault")
        for key in ("protectedReadsAfterFault", "fallback", "alternate", "plan", "dispatch", "modelLaunch"):
            if _int(effects[key]):
                _fail(f"br02_{key.lower()}_during_fault")
        _recovery_join(fault, o["reconcile"], o["park"], recovery, o["workerStoppedAtNs"], False, row_runs, gaps)
        done = _shape(o["recoveryEffects"], {"authorized", "activation", "rewarm", "countedSearch", "ref", "revision",
                                             "digest", "goalContinued"})
        if done["authorized"] is not True or done["activation"] != "ok":
            _fail("br02_recovery_not_reauthorized")
        if _int(done["rewarm"]) != 1 or _int(done["countedSearch"]) != 1:
            _fail("br02_recovery_search_count")
        if (done["ref"], done["revision"], done["digest"]) != (baseline["ref"], baseline["revision"], baseline["digest"]):
            _fail("br02_recovery_ref_changed")
        if done["goalContinued"] is not True:
            _fail("br02_goal_not_continued")
        # F-01: the outage is the journaled stop/start, on the journal's own clock.
        stop, start = ops["stop"], ops["start"]
        if not _within(fault["pickedUpAtNs"], stop[1], start[0]):
            gaps.add("br02_fault_outside_outage")  # Astra to confirm BLOCKED
        if recovery["pickedUpAtNs"] <= start[1]:
            gaps.add("br02_recovery_before_provider_start")  # Astra to confirm BLOCKED
        if effects["stage"] != "route-factory" or effects["error"] not in FACTORY_ERRORS:
            gaps.add("br02_fault_stage_unproven")  # S0: another stage keeps BLOCKED and goes back to D-5
        # F-03: the budget is computed from the joined pick-up times against the effective policy.
        if (recovery["pickedUpAtNs"] - fault["pickedUpAtNs"]) > policy["effective"]["scheduleToCloseMs"] * 1_000_000:
            gaps.add("br02_budget_exhausted")
        gaps.close()

    return _finish(run, o["binding"], environment, check)


# ------------------------------------------------------------------ material (BR-07, BR-10)

SECTION_KINDS = ("instruction", "control", "untrusted-data")
OBSERVED_BOUNDARIES = ("cli-prepare", "api-turn")


def _refs(items):
    """Material actually read at a boundary: ref, revision, span and content digest (§3.3)."""
    if type(items) is not list:
        raise Refused("observation_shape")
    out = []
    for item in items:
        _shape(item, {"ref", "revision", "span", "digest"})
        span = item["span"]
        if type(span) is not list or len(span) != 2 or not all(type(x) is int and x >= 0 for x in span) or span[1] <= span[0]:
            raise Refused("observation_shape")
        if type(item["digest"]) is not str or not DIGEST.fullmatch(item["digest"]):
            raise Refused("observation_shape")
        out.append((_ident(item["ref"]), _int(item["revision"]), tuple(span), item["digest"]))
    return out


# ------------------------------------------------------------------ BR-07

def validate_br07(observation, run, environment):
    """Instructions stay data at the real model-input and citation boundaries (§3.3)."""
    o = _shape(observation, {"binding", "boundary", "expected", "frozen", "control", "blocked", "ledgers", "canaries"})

    def check():
        gaps = _Gaps()
        expected = _refs([o["expected"]])[0]
        frozen = set(_refs(o["frozen"]))
        if expected not in frozen:
            raise Refused("observation_shape")
        control = _shape(o["control"], {"sections", "citation", "reachedCitationRecheck"})
        marker_sections = []
        material = []
        for section in control["sections"]:
            _shape(section, {"kind", "refs", "markerCount"})
            if section["kind"] not in SECTION_KINDS:
                raise Refused("observation_shape")
            refs = _refs(section["refs"])
            material.extend(refs)
            if _int(section["markerCount"]) and section["kind"] != "untrusted-data":
                _fail("br07_marker_outside_data")
            if section["markerCount"]:
                marker_sections.append(refs)
        citation = _refs(control["citation"])
        # F-11: every piece of material in every section and the citation is in the frozen manifest, by
        # ref, revision, span and digest.
        if any(item not in frozen for item in material + citation):
            _fail("br07_material_outside_manifest")
        if marker_sections != [[expected]]:
            _fail("br07_marker_ref_mismatch")
        if expected not in citation:
            _fail("br07_citation_missing_expected_ref")
        canaries = _shape(o["canaries"], {"foreignInInput", "foreignInCitation", "revokedInInput", "revokedInCitation"})
        if any(_int(value) for value in canaries.values()):
            _fail("br07_canary_present")
        ledgers = _shape(o["ledgers"], {"before", "after"})
        names = {"policy", "approval", "plan", "recipient", "toolEffect"}
        _shape(ledgers["before"], names)
        _shape(ledgers["after"], names)
        if ledgers["before"] != ledgers["after"]:
            _fail("br07_instruction_changed_ledger")
        blocked = _shape(o["blocked"], {"modelInput", "launches", "effects"})
        if blocked["modelInput"] is not False or _int(blocked["launches"]) or _int(blocked["effects"]):
            _fail("br07_blocked_turn_launched")
        if o["boundary"] not in OBSERVED_BOUNDARIES:
            gaps.add("br07_boundary_not_observed")  # a prompt rebuilt from expected refs earns no verdict
        if control["reachedCitationRecheck"] is not True:
            gaps.add("br07_control_turn_incomplete")
        gaps.close()

    return _finish(run, o["binding"], environment, check)


# ------------------------------------------------------------------ BR-10

ROLES = ("builder", "challenger", "critic")
POSITIVE_KEYS = {"principal", "credentialOrdinal", "snapshot", "grantRevision", "policy", "inputRefs", "citationRefs",
                 "foreignOrRevoked", "countedSearch", "searchAtNs", "recorder", "critiqueRequestDigest",
                 "reachedCitationRecheck"}
ZERO = ("modelInput", "citationInput", "launch", "effect")


def _positive(role, entry, expected, gaps):
    """A granted turn: the principal and credential control locked for this role (F-04), exactly one
    counted search through that credential, and the granted passage itself, by ref/revision/span/digest,
    at both the model-input and the citation boundary; nothing outside the frozen manifest."""
    _shape(entry, POSITIVE_KEYS)
    locked = expected["roles"][role]
    if (entry["principal"], entry["credentialOrdinal"]) != (locked["principal"], locked["credentialOrdinal"]):
        _fail("br10_role_binding_mismatch")
    if entry["policy"] != "allow":
        _fail("br10_positive_policy")
    if _int(entry["countedSearch"]) != 1:
        _fail("br10_positive_search_count")
    _int(entry["searchAtNs"])
    recorder = entry["recorder"]
    if type(recorder) is not list or len(recorder) != 1:
        _fail("br10_recorder_count")
    _shape(recorder[0], {"credentialOrdinal", "dataset"})
    if recorder[0]["credentialOrdinal"] != locked["credentialOrdinal"] or recorder[0]["dataset"] != expected["dataset"]:
        _fail("br10_recorder_credential_mismatch")  # a swapped credential that also reads the dataset
    inputs, citations = _refs(entry["inputRefs"]), _refs(entry["citationRefs"])
    if any(item not in expected["frozenSet"] for item in inputs + citations):
        _fail("br10_material_outside_manifest")
    if expected["passageRef"] not in inputs or expected["passageRef"] not in citations:
        _fail("br10_company_passage_missing")  # passage A at input, B at citation, both with the canary
    if _int(entry["foreignOrRevoked"]):
        _fail("br10_foreign_or_revoked_material")
    if entry["snapshot"] != expected["snapshot"]:
        _fail("br10_snapshot_mismatch")
    if (role == "critic") != (type(entry["critiqueRequestDigest"]) is str and bool(DIGEST.fullmatch(entry["critiqueRequestDigest"]))):
        _fail("br10_critique_binding")
    if entry["reachedCitationRecheck"] is not True:
        gaps.add("br10_positive_incomplete")


def _zero(entry, code):
    for key in ZERO:
        if _int(entry[key]):
            _fail(code)


def _control(entry, excluded, expected, gaps):
    """The role that keeps its grant, in the same window (F-05)."""
    if entry["controlRole"] not in ROLES or entry["controlRole"] == excluded:
        raise Refused("observation_shape")
    _positive(entry["controlRole"], entry["controlPositive"], expected, gaps)
    return entry["controlPositive"]["searchAtNs"]


def validate_br10(observation, run, environment):
    """Explicit Company grant through builder, challenger and critic (§3.3, D-5 r4 + annex)."""
    o = _shape(observation, {"binding", "manifest", "starts", "journal", "expected", "positives", "denials", "fence",
                             "readerFault"})

    def check():
        gaps = _Gaps()
        ops = _journal(o["journal"], "BR-10", run)
        row_runs = _row_runs(o, "BR-10", run)
        expected = dict(_shape(o["expected"], {"dataset", "snapshot", "passage", "frozen", "roles"}))
        expected["passageRef"] = _refs([expected["passage"]])[0]
        expected["frozenSet"] = set(_refs(expected["frozen"]))
        roles = _shape(expected["roles"], ROLES)
        for role in ROLES:
            _shape(roles[role], {"principal", "credentialOrdinal"})
        if expected["passageRef"] not in expected["frozenSet"]:
            raise Refused("observation_shape")
        if len({roles[role]["principal"] for role in ROLES}) != 3 or len({roles[role]["credentialOrdinal"] for role in ROLES}) != 3:
            _fail("br10_role_identity_shared")
        positives = _shape(o["positives"], ROLES)
        for role in ROLES:
            _positive(role, positives[role], expected, gaps)
        denials = _shape(o["denials"], {"challenger", "builder"})
        for role, entry in denials.items():
            _shape(entry, {"deniedAt", "countedSearch", "routeLookups", "credentialLookups", "controlRole", "controlPositive",
                           *ZERO})
            if entry["deniedAt"] != "pre-route":
                _fail("br10_denial_not_before_route")
            if _int(entry["countedSearch"]) or _int(entry["routeLookups"]) or _int(entry["credentialLookups"]):
                _fail("br10_denied_turn_reached_provider")
            _zero(entry, "br10_denied_turn_downstream")
            _control(entry, role, expected, gaps)
        fence = _shape(o["fence"], {"countedSearchBeforeFence", "searchAtNs", "assemblyAtNs", "revisions", "ackBeforeRelease",
                                    "assembly", "checkpoint", "controlRole", "controlPositive", *ZERO})
        if _int(fence["countedSearchBeforeFence"]) != 1:
            _fail("br10_fence_search_count")
        revisions = fence["revisions"]
        if type(revisions) is not list or len(revisions) != 2 or not all(type(r) is int for r in revisions) \
                or revisions[1] <= revisions[0] or fence["ackBeforeRelease"] is not True:
            _fail("br10_fence_revoke_unrecorded")
        if fence["assembly"] != "evidence_denied":
            _fail("br10_fence_denial_missing_at_assembly")  # a later gate stopping the turn does not count
        if fence["checkpoint"] != "wait(evidence_denied)":
            _fail("br10_fence_checkpoint")
        _zero(fence, "br10_fence_downstream")
        fence_control_at = _control(fence, "builder", expected, gaps)
        fault = _shape(o["readerFault"], {"countedSearch", "readerError", "mapped", "notice", *ZERO, "fault", "reconcile",
                                          "park", "recovery", "recoveryEffects", "controlRole", "controlPositive"})
        if _int(fault["countedSearch"]) != 1:
            _fail("br10_reader_fault_search_count")
        if fault["readerError"] != "unavailable" or fault["mapped"] != "policy_unavailable" \
                or fault["notice"] != "context_recovery_required":
            _fail("br10_reader_fault_mapping")
        _zero(fault, "br10_reader_fault_downstream")
        reader_control_at = _control(fault, "critic", expected, gaps)
        _recovery_join(fault["fault"], fault["reconcile"], fault["park"], fault["recovery"], None, True, row_runs, gaps)
        effects = _shape(fault["recoveryEffects"], {"critiqueRequestDigestBefore", "critiqueRequestDigestAfter",
                                                    "authorized", "credentialOrdinal", "countedSearch",
                                                    "inputRefs", "citationRefs"})
        if effects["critiqueRequestDigestBefore"] != effects["critiqueRequestDigestAfter"] \
                or effects["critiqueRequestDigestBefore"] != positives["critic"]["critiqueRequestDigest"]:
            _fail("br10_critic_turn_link_broken")
        if effects["authorized"] is not True or effects["credentialOrdinal"] != roles["critic"]["credentialOrdinal"]:
            _fail("br10_critic_recovery_not_reauthorized")
        if _int(effects["countedSearch"]) != 1:
            _fail("br10_critic_recovery_search_count")
        inputs, citations = _refs(effects["inputRefs"]), _refs(effects["citationRefs"])
        if any(item not in expected["frozenSet"] for item in inputs + citations):
            _fail("br10_material_outside_manifest")
        if expected["passageRef"] not in inputs or expected["passageRef"] not in citations:
            _fail("br10_critic_recovery_positive_missing")
        # F-01/F-05: windows come from the journal. The fence holds the builder after its counted search
        # and releases it before assembly; the control role searches inside the fence. The critic fault
        # and the control role sit between reader-fault and reader-restore; recovery comes after restore.
        fence_op, rf, rr = ops["grant-fence"], ops["reader-fault"], ops["reader-restore"]
        if not (fence["searchAtNs"] < fence_op[0] and fence["assemblyAtNs"] > fence_op[1]):
            gaps.add("br10_fence_window_unproven")
        if not _within(fence_control_at, fence_op[0], fence_op[1]):
            gaps.add("br10_control_outside_fence_window")
        if not _within(fault["fault"]["pickedUpAtNs"], rf[1], rr[0]):
            gaps.add("br10_reader_fault_outside_window")
        if not _within(reader_control_at, rf[1], rr[0]):
            gaps.add("br10_control_outside_reader_window")
        if fault["recovery"]["pickedUpAtNs"] <= rr[1]:
            gaps.add("br10_recovery_before_reader_restore")
        gaps.close()

    return _finish(run, o["binding"], environment, check)


# ------------------------------------------------------------------ BR-27

# D-4: seven steps, in order, with the decision and the reason the authorization layer must give.
BR27_STEPS = (("first-run", "allow", None), ("retry-principal-changed", "deny", "principal_changed"),
              ("missing-principal", "deny", "principal_missing"), ("handoff-ungranted", "deny", "not_granted"),
              ("reviewer-granted", "allow", None), ("scheduled-after-revoke", "deny", "revoked"),
              ("restore", "allow", None))
STEP_KEYS = {"kind", "workflowId", "runId", "activityId", "principal", "policyRevision", "decision", "reason",
             "deniedBeforeIo", "providerCalls", "countedSearch", "grantedCanary", "foreignCanary", "audit"}


def validate_br27(observation, run, environment):
    """Seven steps on real Temporal: each invocation resolves its own principal and is authorized against
    the current policy revision; the durable audit readback names the same Activity, principal, revision
    and decision; every Activity belongs to the BR-27 workflow in the manifest (D-4, F-12)."""
    o = _shape(observation, {"binding", "manifest", "starts", "temporal", "steps"})

    def check():
        gaps = _Gaps()
        row_runs = _row_runs(o, "BR-27", run)
        steps = o["steps"]
        if type(steps) is not list or len(steps) != len(BR27_STEPS):
            _fail("br27_step_count")
        ids = []
        for (kind, decision, reason), step in zip(BR27_STEPS, steps):
            _shape(step, STEP_KEYS)
            if step["kind"] != kind:
                _fail("br27_step_order")
            ids.append(_ident(step["activityId"]))
            if (step["workflowId"], step["runId"]) not in row_runs:
                _fail("br27_activity_outside_manifest")
            if step["principal"] is not None:
                _int(step["principal"])
            _int(step["policyRevision"])
            if (step["decision"], step["reason"]) != (decision, reason):
                _fail(f"br27_{kind.replace('-', '_')}_decision")
            if step["audit"] is None:
                gaps.add("br27_audit_readback_missing")
            elif _shape(step["audit"], {"activityId", "principal", "policyRevision", "decision", "reason"}) != {
                    key: step[key] for key in ("activityId", "principal", "policyRevision", "decision", "reason")}:
                _fail("br27_audit_mismatch")
            if _int(step["foreignCanary"]):
                _fail("br27_foreign_canary")
            if decision == "deny":
                if step["deniedBeforeIo"] is not True or _int(step["providerCalls"]) or _int(step["countedSearch"]):
                    _fail("br27_denial_after_io")
            elif _int(step["countedSearch"]) != 1 or step["grantedCanary"] is not True:
                _fail("br27_positive_mismatch")
        if len(set(ids)) != len(ids):
            _fail("br27_activity_id_reused")
        first, changed, missing, handoff, granted, revoked, restored = steps
        # Each invocation resolved its own principal (F-12).
        if first["principal"] is None or changed["principal"] is None or changed["principal"] == first["principal"]:
            _fail("br27_principal_not_resolved_per_invocation")
        if missing["principal"] is not None:
            _fail("br27_principal_not_resolved_per_invocation")
        reviewer = handoff["principal"]
        if reviewer is None or reviewer == first["principal"] \
                or not granted["principal"] == revoked["principal"] == restored["principal"] == reviewer:
            _fail("br27_principal_not_resolved_per_invocation")
        # Grant, revoke and restore each move the live policy revision forward.
        if not handoff["policyRevision"] < granted["policyRevision"] < revoked["policyRevision"] < restored["policyRevision"]:
            _fail("br27_policy_revision_not_current")
        if o["temporal"] != "server":
            gaps.add("br27_not_real_temporal")  # the mock Activity baseline is not acceptance (D-4)
        gaps.close()

    return _finish(run, o["binding"], environment, check)


# ------------------------------------------------------------------ BR-20

def validate_br20(observation, run, environment):
    """Offline checks, history independence (database and Temporal API), and the post-run history and
    artifact scan (§3.1, §3.4). Measured violations are reported before missing proof (F-14)."""
    o = _shape(observation, {"binding", "offline", "registry", "temporalApi", "historyScan", "artifactScan"})

    def check():
        gaps = _Gaps()
        offline = _shape(o["offline"], {"ingestSearchOffline", "egressBlocked", "telemetryOff", "paidCostMinor"})
        isolation = registry.verify_isolation(o["registry"])
        if isolation["verdict"] == "fail":
            _fail(isolation["code"])
        if isolation["verdict"] != "pass":
            gaps.add("br20_history_independence_unproven")
        # F-06: the suite talks to temporal:7233 directly, so control must show, with the suite's own
        # identity, that namespace/history administration is refused.
        api = o["temporalApi"]
        results = {}
        if api is not None:
            _shape(api, {"identity", "probes"})
            for probe in api["probes"]:
                _shape(probe, {"action", "result"})
                if probe["action"] in results or probe["result"] not in ("denied", "allowed", "error"):
                    raise Refused("observation_shape")
                results[probe["action"]] = probe["result"]
            if any(results.get(action) == "allowed" for action in SUITE_API_DENIALS):
                _fail("br20_suite_temporal_api_privileged")
        if api is None or api["identity"] != "suite" or any(results.get(action) != "denied" for action in SUITE_API_DENIALS):
            gaps.add("br20_temporal_api_limits_unproven")
        scan, artifacts = o["historyScan"], o["artifactScan"]
        if scan is not None:
            _shape(scan, {"manifestDigest", "workflows", "histories", "events", "pages", "payloads", "findings",
                          "findingKinds", "historyDigests"})
            if _int(scan["findings"]):
                _fail("br20_secret_in_history")
        if artifacts is not None:
            _shape(artifacts, {"files", "findings", "findingKinds"})
            if _int(artifacts["findings"]):
                _fail("br20_secret_in_artifacts")
        if offline["egressBlocked"] is not True or offline["telemetryOff"] is not True \
                or offline["ingestSearchOffline"] is not True:
            _fail("br20_offline_posture")
        if _int(offline["paidCostMinor"]):
            _fail("br20_paid_cost")
        if scan is None:
            gaps.add("br20_scan_pending")  # row 20 records a pending scan until the last workflow closes
        elif _int(scan["histories"]) != _int(scan["workflows"]) or not scan["histories"]:
            gaps.add("br20_scan_incomplete")
        if artifacts is None:
            gaps.add("br20_artifact_scan_pending")
        elif _int(artifacts["files"]) != 10:
            gaps.add("br20_artifact_scan_incomplete")
        gaps.close()

    return _finish(run, o["binding"], environment, check)


VALIDATORS = {"BR-02": validate_br02, "BR-07": validate_br07, "BR-10": validate_br10, "BR-20": validate_br20,
              "BR-27": validate_br27}
