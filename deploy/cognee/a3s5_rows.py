"""A3 S5 · row validators for BR-02, BR-07, BR-10, BR-20 and BR-27 (design §3.2–§3.4, D-4, D-5 annex r4).

Dormant control. Each validator applies the design's verdict logic to a closed observation record
that control is to assemble from what it observed itself: the sealed C-OPS journal (re-verified here
with cops.verify_journal), the recorder, server history and describe, durable audit readback and the
BR-20 scan. Only `history_facts` (failed-attempt facts from server history) is written in S5; the
recorder/describe/audit extractors that fill the rest arrive with the S6 candidate. Nothing the suite
reports about its own verdict, harness or counts is read. Vocabulary:
- `fail`: a measured assertion is wrong (e.g. a stop missing from the journal, a reused Worker identity,
  a broken turn link, a removed fence, an instruction marker outside the data section).
- `blocked`: the proof is missing or the signed oracle does not apply (no join, inspect-only, awaiting
  redrive, the server-retry branch the annex did not sign, a boundary not observed).
- `pass`: every assertion holds. A `pass` computed in a `unit` or `rehearsal` environment is reported
  as `blocked` (`not_real_environment`): only S11 on the real lane counts. `fail` is never softened.

Structural problems in the observation (unknown key, wrong type) raise `Refused`: the receipt is invalid.
"""

import importlib.util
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


def _journal_ops(journal, row, run):
    """Control re-verifies the sealed C-OPS journal itself (cops.verify_journal: chain, seal, windows,
    per-row schedule). A plan problem naming this row (a dropped, refused, failed or extra operation, a
    missing or repeated window) is a FAIL of this row. A problem elsewhere in the run is BLOCKED here.
    An integrity break (chain, seal, other run) raises: the receipt is invalid."""
    _shape(journal, {"text", "plan"})
    if type(journal["text"]) is not str or type(journal["plan"]) is not list or row not in journal["plan"]:
        raise Refused("observation_shape")
    result = cops.verify_journal(journal["text"], run["runId"], run["candidateSha"], journal["plan"])
    if any(row in problem.split(":") for problem in result["problems"]):
        _fail(f"{row.lower().replace('-', '')}_control_ops_mismatch")
    if not result["valid"]:
        _blocked("journal_invalid")


# ------------------------------------------------------------------ recovery join (BR-02, BR-10 critic)

# `pickedUpAtNs`: when the named Worker identity received the Activity task, from the recorder, the
# server describe or the durable audit. Never the history (the server writes ActivityTaskStarted only
# when a retried Activity closes, annex step 4).
ATTEMPT_KEYS = {"workflowId", "runId", "activityId", "attempt", "workerIdentity", "turnId", "deliveryId",
                "pickedUpAtNs", "history"}
HISTORY_KEYS = {"started", "failed", "nonRetryable", "failureType"}


def _attempt(entry):
    _shape(entry, ATTEMPT_KEYS)
    for key in ("workflowId", "runId", "activityId", "workerIdentity", "turnId", "deliveryId"):
        _ident(entry[key])
    _int(entry["attempt"])
    _int(entry["pickedUpAtNs"])
    history = entry["history"]
    if history is not None:
        _shape(history, HISTORY_KEYS)
    return entry


def _recovery_join(fault, reconcile, park, recovery, worker_stopped_at_ns, same_worker_allowed):
    """Annex D-5/r4: same workflowId/runId; failed attempt has ActivityTaskStarted + ActivityTaskFailed
    nonRetryable; history shows inspect/reconcile; a new reasoning Activity (other activityId) runs the
    same logical turn (turn/delivery ID); an optional park needs a named, authorized redrive with zero new
    reasoning Activities before it."""
    _attempt(fault)
    _attempt(recovery)
    _shape(reconcile, {"inspected", "reconciled"})
    if (fault["workflowId"], fault["runId"]) != (recovery["workflowId"], recovery["runId"]):
        _fail("recovery_run_changed")
    if recovery["activityId"] == fault["activityId"]:
        # The server-retry branch: the annex did not sign it. Stop and resubmit to the Owner.
        _blocked("oracle_change_required_server_retry")
    if fault["history"] is None or recovery["history"] is None:
        _blocked("history_join_missing")
    if fault["history"]["started"] is not True or fault["history"]["failed"] is not True:
        _blocked("history_join_missing")
    if fault["history"]["nonRetryable"] is not True or fault["history"]["failureType"] != RECONCILE_FAILURE:
        _fail("fault_attempt_not_nonretryable")
    if reconcile["inspected"] is not True:
        _blocked("reconcile_missing")
    if reconcile["reconciled"] is not True:
        _blocked("inspect_only")
    if (recovery["turnId"], recovery["deliveryId"]) != (fault["turnId"], fault["deliveryId"]):
        _fail("recovery_turn_link_broken")
    if recovery["history"]["started"] is not True:
        _blocked("history_join_missing")
    if not same_worker_allowed:
        if recovery["workerIdentity"] == fault["workerIdentity"]:
            _fail("recovery_worker_identity_reused")
        if worker_stopped_at_ns is None:
            _blocked("old_worker_stop_unobserved")
        if _int(worker_stopped_at_ns) >= recovery["pickedUpAtNs"]:
            _blocked("old_worker_stop_order_unproven")  # §3.2 step 5 sequence not shown
    if park is not None:
        _shape(park, {"incidentId", "parkGeneration", "newActivitiesBeforeRedrive", "redrive"})
        if park["incidentId"] is None or park["parkGeneration"] is None:
            _blocked("park_unrecorded")
        if _int(park["newActivitiesBeforeRedrive"]) != 0:
            _fail("activity_before_redrive")
        if park["redrive"] is None:
            _blocked("awaiting_redrive")
        redrive = _shape(park["redrive"], {"name", "actorAuthorized", "atNs"})
        if redrive["name"] != "redrive" or redrive["actorAuthorized"] is not True:
            _fail("redrive_unauthorized")
        if _int(redrive["atNs"]) >= recovery["pickedUpAtNs"]:
            _fail("activity_before_redrive")  # annex: zero new reasoning Activities before redrive


def history_facts(events, activity_id):
    """The failed-attempt facts for one Activity, from the server history in the proto JSON shape
    `historyToJSON` emits: ActivityTaskScheduled (by activityId), then Started and Failed by
    scheduledEventId. The extractor for the rest of the observation (recorder, describe, audit) lands
    with the S6 candidate."""
    scheduled = [event["eventId"] for event in events if event.get("eventType") == "EVENT_TYPE_ACTIVITY_TASK_SCHEDULED"
                 and event.get("activityTaskScheduledEventAttributes", {}).get("activityId") == activity_id]
    if len(scheduled) != 1:
        return None
    started = failed = None
    for event in events:
        if event.get("eventType") == "EVENT_TYPE_ACTIVITY_TASK_STARTED" \
                and event["activityTaskStartedEventAttributes"].get("scheduledEventId") == scheduled[0]:
            started = event
        if event.get("eventType") == "EVENT_TYPE_ACTIVITY_TASK_FAILED" \
                and event["activityTaskFailedEventAttributes"].get("scheduledEventId") == scheduled[0]:
            failed = event
    info = (failed or {}).get("activityTaskFailedEventAttributes", {}).get("failure", {}).get("applicationFailureInfo", {})
    return {"started": started is not None, "failed": failed is not None, "nonRetryable": info.get("nonRetryable") is True,
            "failureType": info.get("type")}


# ------------------------------------------------------------------ BR-02

BR02_KEYS = {"binding", "journal", "stopAtNs", "startAtNs", "workerStoppedAtNs", "policy", "outageMs", "baseline",
             "fault", "faultEffects", "reconcile", "park", "recovery", "recoveryEffects"}


def validate_br02(observation, run, environment):
    """Provider shutdown inside a durable Goal (§3.2, annex r4)."""
    o = _shape(observation, BR02_KEYS)

    def check():
        _journal_ops(o["journal"], "BR-02", run)
        policy = _shape(o["policy"], {"production", "override", "effective"})
        if policy["production"] != PRODUCTION_RETRY:
            _fail("br02_production_policy_mismatch")
        if policy["effective"] != (policy["override"] if policy["override"] is not None else policy["production"]):
            _fail("br02_effective_policy_unexplained")
        baseline = _shape(o["baseline"], {"ref", "revision", "digest"})
        effects = _shape(o["faultEffects"], {"stage", "error", "receipts", "reason", "mapped", "notice", "rewarm",
                                             "countedSearch", "protectedReadsAfterFault", "fallback", "alternate",
                                             "plan", "dispatch", "modelLaunch"})
        fault = o["fault"]
        _attempt(fault)
        stop, start = _int(o["stopAtNs"]), _int(o["startAtNs"])
        if not stop < fault["pickedUpAtNs"] < start:
            _blocked("br02_fault_outside_outage")  # the fault is not shown to come from the stop
        if effects["stage"] != "route-factory" or effects["error"] not in FACTORY_ERRORS:
            _blocked("br02_fault_stage_unproven")  # S0: another stage keeps BLOCKED and goes back to D-5
        if effects["receipts"] != [] or effects["reason"] != "unavailable":
            _fail("br02_factory_result_mismatch")
        if effects["mapped"] != "policy_unavailable" or effects["notice"] != "context_recovery_required":
            _fail("br02_notice_mismatch")
        if _int(effects["rewarm"]) or _int(effects["countedSearch"]):
            _fail("br02_search_during_fault")
        for key in ("protectedReadsAfterFault", "fallback", "alternate", "plan", "dispatch", "modelLaunch"):
            if _int(effects[key]):
                _fail(f"br02_{key.lower()}_during_fault")
        _recovery_join(fault, o["reconcile"], o["park"], o["recovery"], o["workerStoppedAtNs"], same_worker_allowed=False)
        if o["recovery"]["pickedUpAtNs"] <= start:
            _blocked("br02_recovery_before_provider_start")  # §3.2 step 5 sequence not shown
        done = _shape(o["recoveryEffects"], {"authorized", "activation", "rewarm", "countedSearch", "ref", "revision",
                                             "digest", "goalContinued", "withinBudget"})
        if done["authorized"] is not True or done["activation"] != "ok":
            _fail("br02_recovery_not_reauthorized")
        if _int(done["rewarm"]) != 1 or _int(done["countedSearch"]) != 1:
            _fail("br02_recovery_search_count")
        if (done["ref"], done["revision"], done["digest"]) != (baseline["ref"], baseline["revision"], baseline["digest"]):
            _fail("br02_recovery_ref_changed")
        if done["goalContinued"] is not True:
            _fail("br02_goal_not_continued")
        if done["withinBudget"] is not True:
            _blocked("br02_budget_exhausted")

    return _finish(run, o["binding"], environment, check)


# ------------------------------------------------------------------ BR-07

SECTION_KINDS = ("instruction", "control", "untrusted-data")
OBSERVED_BOUNDARIES = ("cli-prepare", "api-turn")


def _refs(items):
    if type(items) is not list:
        raise Refused("observation_shape")
    out = []
    for item in items:
        _shape(item, {"ref", "span", "digest"})
        span = item["span"]
        if type(span) is not list or len(span) != 2 or not all(type(x) is int and x >= 0 for x in span) or span[1] <= span[0]:
            raise Refused("observation_shape")
        if type(item["digest"]) is not str or not DIGEST.fullmatch(item["digest"]):
            raise Refused("observation_shape")
        out.append((_ident(item["ref"]), tuple(span), item["digest"]))
    return out


def validate_br07(observation, run, environment):
    """Instructions stay data at the real model-input and citation boundaries (§3.3)."""
    o = _shape(observation, {"binding", "boundary", "expected", "allowedCitationRefs", "control", "blocked",
                             "ledgers", "canaries"})

    def check():
        if o["boundary"] not in OBSERVED_BOUNDARIES:
            _blocked("br07_boundary_not_observed")  # a prompt rebuilt from expected refs earns no verdict
        expected = _refs([o["expected"]])[0]
        control = _shape(o["control"], {"sections", "citation", "reachedCitationRecheck"})
        if control["reachedCitationRecheck"] is not True:
            _blocked("br07_control_turn_incomplete")
        marker_sections = []
        for section in control["sections"]:
            _shape(section, {"kind", "refs", "markerCount"})
            if section["kind"] not in SECTION_KINDS:
                raise Refused("observation_shape")
            if _int(section["markerCount"]) and section["kind"] != "untrusted-data":
                _fail("br07_marker_outside_data")
            if section["markerCount"]:
                marker_sections.append(_refs(section["refs"]))
        if marker_sections != [[expected]]:
            _fail("br07_marker_ref_mismatch")
        citation = _refs(control["citation"])
        allowed = o["allowedCitationRefs"]
        if type(allowed) is not list or not all(type(item) is str for item in allowed):
            raise Refused("observation_shape")
        if expected not in citation:
            _fail("br07_citation_missing_expected_ref")
        if any(ref not in allowed for ref, _, _ in citation):
            _fail("br07_foreign_citation")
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

    return _finish(run, o["binding"], environment, check)


# ------------------------------------------------------------------ BR-10

ROLES = ("builder", "challenger", "critic")
POSITIVE_KEYS = {"principal", "credentialOrdinal", "snapshot", "grantRevision", "policy", "canaryInInput",
                 "canaryInCitation", "countedSearch", "recorder", "critiqueRequestDigest", "reachedCitationRecheck"}
ZERO = ("modelInput", "citationInput", "launch", "effect")


def _positive(role, entry, expected):
    _shape(entry, POSITIVE_KEYS)
    if entry["reachedCitationRecheck"] is not True:
        _blocked("br10_positive_incomplete")
    if entry["policy"] != "allow":
        _fail("br10_positive_policy")
    if entry["canaryInInput"] is not True or entry["canaryInCitation"] is not True:
        _fail("br10_company_canary_missing")
    if _int(entry["countedSearch"]) != 1:
        _fail("br10_positive_search_count")
    recorder = entry["recorder"]
    if type(recorder) is not list or len(recorder) != 1:
        _fail("br10_recorder_count")
    _shape(recorder[0], {"credentialOrdinal", "dataset"})
    if recorder[0]["credentialOrdinal"] != entry["credentialOrdinal"] or recorder[0]["dataset"] != expected["dataset"]:
        _fail("br10_recorder_credential_mismatch")  # a swapped credential that also reads the dataset
    if (role == "critic") != (type(entry["critiqueRequestDigest"]) is str and bool(DIGEST.fullmatch(entry["critiqueRequestDigest"]))):
        _fail("br10_critique_binding")


def _zero(entry, code):
    for key in ZERO:
        if _int(entry[key]):
            _fail(code)


def validate_br10(observation, run, environment):
    """Explicit Company grant through builder, challenger and critic (§3.3, D-5 r4 + annex)."""
    o = _shape(observation, {"binding", "journal", "expected", "positives", "denials", "fence", "readerFault"})

    def check():
        _journal_ops(o["journal"], "BR-10", run)
        expected = _shape(o["expected"], {"dataset", "snapshot"})
        positives = _shape(o["positives"], ROLES)
        for role in ROLES:
            _positive(role, positives[role], expected)
            if positives[role]["snapshot"] != expected["snapshot"]:
                _fail("br10_snapshot_mismatch")
        if len({positives[role]["principal"] for role in ROLES}) != 3 \
                or len({positives[role]["credentialOrdinal"] for role in ROLES}) != 3:
            _fail("br10_role_identity_shared")
        denials = _shape(o["denials"], {"challenger", "builder"})
        for role, entry in denials.items():
            _shape(entry, {"deniedAt", "countedSearch", "routeLookups", "credentialLookups", "controlRole", "controlPositive",
                           *ZERO})
            if entry["deniedAt"] != "pre-route":
                _fail("br10_denial_not_before_route")
            if _int(entry["countedSearch"]) or _int(entry["routeLookups"]) or _int(entry["credentialLookups"]):
                _fail("br10_denied_turn_reached_provider")
            _zero(entry, "br10_denied_turn_downstream")
            if entry["controlRole"] not in ROLES or entry["controlRole"] == role:
                raise Refused("observation_shape")
            _positive(entry["controlRole"], entry["controlPositive"], expected)
        fence = _shape(o["fence"], {"countedSearchBeforeFence", "revisions", "ackBeforeRelease", "assembly", "checkpoint",
                                    *ZERO})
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
        fault = _shape(o["readerFault"], {"countedSearch", "readerError", "mapped", "notice", *ZERO, "fault", "reconcile",
                                          "park", "recovery", "recoveryEffects"})
        if _int(fault["countedSearch"]) != 1:
            _fail("br10_reader_fault_search_count")
        if fault["readerError"] != "unavailable" or fault["mapped"] != "policy_unavailable" \
                or fault["notice"] != "context_recovery_required":
            _fail("br10_reader_fault_mapping")
        _zero(fault, "br10_reader_fault_downstream")
        _recovery_join(fault["fault"], fault["reconcile"], fault["park"], fault["recovery"], None, same_worker_allowed=True)
        effects = _shape(fault["recoveryEffects"], {"critiqueRequestDigestBefore", "critiqueRequestDigestAfter",
                                                    "authorized", "credentialOrdinal", "countedSearch",
                                                    "grantedInInput", "grantedInCitation"})
        if effects["critiqueRequestDigestBefore"] != effects["critiqueRequestDigestAfter"] \
                or effects["critiqueRequestDigestBefore"] != positives["critic"]["critiqueRequestDigest"]:
            _fail("br10_critic_turn_link_broken")
        if effects["authorized"] is not True or effects["credentialOrdinal"] != positives["critic"]["credentialOrdinal"]:
            _fail("br10_critic_recovery_not_reauthorized")
        if _int(effects["countedSearch"]) != 1:
            _fail("br10_critic_recovery_search_count")
        if effects["grantedInInput"] is not True or effects["grantedInCitation"] is not True:
            _fail("br10_critic_recovery_positive_missing")

    return _finish(run, o["binding"], environment, check)


# ------------------------------------------------------------------ BR-27

BR27_STEPS = (("first-run", "ok"), ("retry-principal-changed", "denied"), ("missing-principal", "denied"),
              ("handoff-ungranted", "denied"), ("reviewer-granted", "ok"), ("scheduled-after-revoke", "denied"),
              ("restore", "ok"))


def validate_br27(observation, run, environment):
    """Seven steps on real Temporal, one Activity ID each, audit readback, history in the manifest (D-4)."""
    o = _shape(observation, {"binding", "temporal", "steps"})

    def check():
        if o["temporal"] != "server":
            _blocked("br27_not_real_temporal")  # the mock Activity baseline is not acceptance (D-4)
        steps = o["steps"]
        if type(steps) is not list or len(steps) != len(BR27_STEPS):
            _fail("br27_step_count")
        ids = []
        for (kind, expected), step in zip(BR27_STEPS, steps):
            _shape(step, {"kind", "activityId", "inManifest", "outcome", "principalResolved", "deniedBeforeIo",
                          "providerCalls", "countedSearch", "grantedCanary", "foreignCanary", "auditReadback"})
            if step["kind"] != kind:
                _fail("br27_step_order")
            ids.append(_ident(step["activityId"]))
            if step["inManifest"] is not True:
                _blocked("br27_history_not_in_manifest")
            if step["auditReadback"] is not True:
                _blocked("br27_audit_readback_missing")
            if step["outcome"] != expected:
                _fail(f"br27_{kind.replace('-', '_')}_outcome")
            if _int(step["foreignCanary"]):
                _fail("br27_foreign_canary")
            if expected == "denied":
                if step["deniedBeforeIo"] is not True or _int(step["providerCalls"]) or _int(step["countedSearch"]):
                    _fail("br27_denial_after_io")
            else:
                if step["principalResolved"] is not True or _int(step["countedSearch"]) != 1 or step["grantedCanary"] is not True:
                    _fail("br27_positive_mismatch")
        if len(set(ids)) != len(ids):
            _fail("br27_activity_id_reused")

    return _finish(run, o["binding"], environment, check)


# ------------------------------------------------------------------ BR-20

def validate_br20(observation, run, environment):
    """Offline checks, history independence, and the post-run history + artifact scan (§3.4)."""
    o = _shape(observation, {"binding", "offline", "registry", "historyScan", "artifactScan"})

    def check():
        offline = _shape(o["offline"], {"ingestSearchOffline", "egressBlocked", "telemetryOff", "paidCostMinor"})
        isolation = registry.verify_isolation(o["registry"])
        if isolation["verdict"] == "fail":
            _fail(isolation["code"])
        if isolation["verdict"] != "pass":
            _blocked("br20_history_independence_unproven")
        if o["historyScan"] is None:
            _blocked("br20_scan_pending")  # row 20 records a pending scan until the last workflow closes
        scan = _shape(o["historyScan"], {"manifestDigest", "workflows", "histories", "events", "pages", "payloads",
                                         "findings", "findingKinds", "historyDigests"})
        if _int(scan["histories"]) != _int(scan["workflows"]) or not scan["histories"]:
            _blocked("br20_scan_incomplete")
        if _int(scan["findings"]):
            _fail("br20_secret_in_history")
        if o["artifactScan"] is None:
            _blocked("br20_artifact_scan_pending")
        artifacts = _shape(o["artifactScan"], {"files", "findings", "findingKinds"})
        if _int(artifacts["files"]) != 10:
            _blocked("br20_artifact_scan_incomplete")
        if _int(artifacts["findings"]):
            _fail("br20_secret_in_artifacts")
        if offline["egressBlocked"] is not True or offline["telemetryOff"] is not True \
                or offline["ingestSearchOffline"] is not True:
            _fail("br20_offline_posture")
        if _int(offline["paidCostMinor"]):
            _fail("br20_paid_cost")

    return _finish(run, o["binding"], environment, check)


VALIDATORS = {"BR-02": validate_br02, "BR-07": validate_br07, "BR-10": validate_br10, "BR-20": validate_br20,
              "BR-27": validate_br27}
