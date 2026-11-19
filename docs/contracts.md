# V2 domain contracts

V2-003 (#4) defines the contract boundary for the [V2 architecture](adr/0001-v2-architecture.md). Runtime schemas and their inferred TypeScript types live in `src/contracts/`. Consumer task numbers refer to PlanVersion v2. Register assertion IDs below refer to the [AC register](ac-register.json).

## Wire compatibility

Every top-level record has an explicit integer `version: 1`. Strict objects reject extra, missing and incorrectly typed fields. Nested references inherit the enclosing record's version unless they are independently versioned records. The tables use **1** for this rule. A boundary that encounters an unsupported version denies before processing. To support a new version, register a new schema and explicit reader or migration, keep the original records, and replay both versions before enabling the new writer.

V2 plans and decisions pin `canonicalizationVersion: 1`. SHA-256 hashes UTF-8 JSON with ECMAScript object-key ordering after lexicographic key sorting at every level. Array order is significant and integer keys retain ECMAScript enumeration order. A digest is calculated over the validated contract. The plan contains the selected tenant, actor and approval capability, task DAG, repository and base pins, paths, commands, DoDs, evidence references, tool and argument hashes, model/skill pins, risk, effective config, grant snapshot and budget policy. Tool manifest hashes cover the entire registered manifest. Changes to these inputs require a newly evaluated binding. Historical evidence stores IDs, revisions and digests. Raw evidence dereference remains subject to live authorization.

The V1 importer hashes the original plan bytes and canonical V1 manifest, then verifies their combined approval digest. A V1 manifest with an omitted runtime digest version means algorithm 1. Algorithm 1 uses the supplied source content digest or the full effective runtime digest. Algorithm 2 hashes effective execution config and omits only the six V1 operational topic keys. Fixture vectors use the V1 validated repo ACL/role, Owner ACL, model route and review-only manifest shape with scrubbed IDs, paths and credential references. Supplied raw plan and manifest bytes, actor, algorithm and all historical finding references are retained. Import eligibility requires mapped and independently resolved actor, tenant, scope, revision, risk and policy equivalence. A validated archive remains a historical record. V2-027 must prove eligibility against its trusted mapping and current policy before issuing any active V2 authority. Missing proof requires fresh Owner approval.

## Definition of Done by contract

Tests are named by the prefixes in `test/contracts/*.test.ts`.

| Contract | Producer | Consumer | Version rule | Denial fixture |
| --- | --- | --- | --- | --- |
| Organization and PersonalDomain | 030 tenant provisioning | 004, 014, 030, 031, 035 | 1, discriminated root | W1 wrong root, A1 Company admin in Personal |
| Workspace and Product | 030 product provisioning | 004, 014, 018, 019, 020, 030, 036 | 1, full parent path | A1 product switch and Product B Telegram |
| GoalPath, PlanPath, TaskPath, RunPath | Gateway, plan publisher and executor | 004, 005, 011, 018, 029 | Enclosing version, product parent required | W1 foreign PlanTask, A1 cross-Goal callback, U1 wrong run |
| ExecutionIsolation | 030 provisioned bindings, 018 run admission | 017–020, 030, 035 | 1, run pins queue, credential, repo, worktree and lease IDs | A3 foreign product and mismatched credential |
| Goal | 005 workflow and sequence/lag projection | 004, 011, 023 | 1, Temporal phase projection | W2 completed Goal cannot execute |
| PlanVersion | 008 canonical publisher | 004, 005, 009, 011, 012, 019 | 1 + canonicalization 1, immutable revision | W1 foreign task, cycle and embedded evidence |
| PlanTask | 008 planner and publisher | 005, 017, 018, 019 | 1, belongs to exact plan | W1 wrong parent, A3 outside approved action |
| DoD | 008 planner and publisher | 009, 019, 021 | 1, observable assertion and check ID | W1 missing or unsupported version |
| Agent | 016 effective role and route binding | 006, 017, 037 | 1, scoped Goal and requested route | W1 missing or unsupported version |
| AgentExecution | 017 supervised launcher | 004, 018, 019, 023, 029 | 1, scoped run, isolated binding, session, launch invocation and fix round | A3 stale lease or mismatched isolation, W2 unconfirmed exit |
| Approval and Callback | 011 authenticated ingress and immutable decision recorder | 004, 005, 015, 019, 027 | 1 + canonicalization 1 for Approval, 1 for Callback | A1 stale/re-scoped callback, A3 wrong approver, revoked grant and missing high-risk approval |
| ImportedApproval and ApprovalEquivalence | 027 copy importer and policy verifier | 027 migration and audit | 1 with recorded V1 runtime algorithm 1 or 2 | W3 changed bytes, unsupported algorithm, mismatched equivalence |
| Finding and Critique | 009 and 021 reviewers and verification | 008, 011, 012, 021 | 1, immutable reviewed digest and snapshot provenance | A5 same served family, stale verification, another principal closing objection |
| ReplanDecision | 012 trusted impact analysis | 004, 005, 011, 018 | 1, binds previous plan and expected revision | A6 stale decision, unauthorized actor and omitted finding |
| Handoff and Question | 006 reasoning handoff, 013 collaboration | 005, 011, 013, 037 | 1, stable logical ID and advancing epoch | W4 stale recipient, expired handoff and stale reassignment result |
| ReasoningOutput | 006 reasoning adapter | 005, 007, 008 | 1, bounded fields and evidence/opaque artifact refs | A2 malformed output, foreign ownership and stale evidence |
| ActionIntent and ApprovedAction | 008 publisher and 019 dispatch broker | 004, 017, 019, 036 | 1 for intent, enclosing version for approved action | A3 forged tool / args and out-of-plan base, A7 old receipt |
| DeliveryAttempt and RemoteObservation | 019 effect adapter or 015 delivery worker | 004, 019, 023, 025, 029 | 1 for attempt, enclosing version for observation | W1 missing version, W2 unknown effect redispatch without readback |
| Event and EvidenceRef | Workflow and command writers | 004 inbox/outbox, 005, 023, 025 | 1 for Event, enclosing version for references. 4 KiB provisional event envelope limit | W1 malformed event and embedded prompt |
| Lease | 018 lease broker | 004, 017, 019, 020, 030 | 1, run parent, epoch and trusted clock | A3 expired lease, W2 unconfirmed stop |
| Brain | 031 memory service | 004, 032–035 | 1, separate Company, Product and Personal roots | W1 Personal under Company root |
| Source and Document | 032 ingestion | 031, 033, 034, 035 | 1, Brain parent, revision, ACL and digest | W1 foreign source parent |
| MemoryRecord | 031 service and 034 governed promotion | 006, 033, 035 | 1, typed memory, verification, lineage, freshness, expiry, tombstone, key and denial watermark | W1 wrong parent, A2 unapproved evidence |
| Capability, Grant and GrantRef | 014/035 policy authority | 004, 011, 013, 030, 031, 036 | 1 for capability/grant, enclosing version for pin; policy/revision/revoke epoch are independent | A4 inactive or widened delegation and unavailable revoke authority |
| ToolManifest and ToolBinding | 036 tool registry | 008, 019, 022, 036 | 1 for manifest; separate manifest and argument-schema versions, pinned hash in the enclosing record | A3 forged metadata, disabled manifest, wrong destination |
| VerifiedSession, Principal and TenantContext | Trusted CLI/API/Telegram/worker adapter and principal broker | Every protected boundary | 1 for inputs; immutable in-process context, fresh authentication/binding on a process boundary | A1 forged context, missing actor and wrong root |
| PlanAuthority, DecisionAuthority, EffectAuthority, ReasoningAuthority | Live plan, permission and execution brokers | Callback, decision, effect and reasoning guards | 1, validate trusted snapshot at entry | A1–A3 stale revision, stale reasoning and missing approval |
| GrantAuthority, HandoffAuthority, ReplanAuthority | Policy, handoff and command brokers | Grant checks and state transition handlers | 1, current snapshots with scoped revisions and epoch | A4 replay watermark mismatch, W4 stale recipient, A6 unsigned scope expansion |
| UsageInvocation and UsageLedgerRecord | 006/016/017/032 reserve and report, 029 settle/reconcile | 004, 023, 029, 039 | 1, typed reservation, settlement, task-link and adjustment records | U1 wrong run and unknown coerced to zero, U2 duplicate settlement, U3 wrong Task parent |
| UsageUnit, UsageUnits, RawUsage and UsageCost | Provider/CLI receipt normalizer and financial adapters | 029 accounting and 039 reporting | Enclosing ledger version, explicit source/accounting semantics and currency | U1 malformed CLI units, U3 list-price estimate mislabeled as billed |

## Trusted boundaries and recovery

Create the adapter at composition time with the real authenticator and server-owned principal lookup. It compares authenticated identity, selected principal and configured scope. GoGo Telegram requires the explicitly configured GoGo product binding. Gateways resolve bot/chat/topic and membership before producing its verified session. The configured product is supplied by the composition root. Context instances are frozen and process-local. Workers re-resolve identity from trusted session/claim records. Opaque callback IDs resolve to server-side bindings before comparison. The contracts check subject, session, expiry, Goal, plan, task/run, action, digest, Goal execution epoch and expected revision. In a verified session, `scopeEpoch` is the membership epoch used by PostgreSQL RLS. In a plan, callback, approval, intent, execution or lease it is the per-Goal execution fence. `PlanAuthority` carries both epochs. A material replan advances only the affected Goal’s execution fence, so a fresh decision and sibling Goals can use the existing membership binding. V2-004/011 consume callback IDs atomically with command deduplication.

Policy snapshots and their clocks come from trusted authorities, never from request bodies or model/tool metadata. Loss of the current authority or a mismatched denial watermark stops admission. Direct grants that permit delegation say so explicitly. A child binds the live parent grant, retains its action, resource and purpose, and can narrow expiry or export capability. Check the entire chain on use. An approval resource includes the product scope, Goal ID, PlanVersion ID and explicit task ID or `null` for a plan-level decision. Both decisions and later use require the grant to match that full path. Only explicit live grants can cross scope for eligible Brain resources. A Personal Brain share must trace to a direct grant from the owner of the referenced Brain, including shares of sources, documents or memories within it. The Brain adapters apply current document ACLs and tombstones before retrieval or export. Artifact authorization requires every contributing document identity, source revision and content digest to resolve and remain readable or exportable for the requested operation. Store no content or credentials in trace references. The core run links correlation ID, command ID, scoped Goal/plan/task/run, logical action, delivery attempt, fix round and usage invocation. A7 and U1–U3 exercise the reference and accounting fields. V2-023 owns telemetry emission, dashboards and alerts.

### Dispatch contract for V2-006

`Effects.dispatch(context, intent, attempt, args, invoke, { invokeTimeoutMs })` starts from a persisted `recorded` intent or a latest attempt reconciled as `absent`. The claim transaction checks the sequence, current Owner and high-risk task approvals, pinned configuration, grants and budget policy, repository revision, destination, normalized arguments, tool schema, execution binding, active lease and invocation reservation. It commits one pending attempt and its fence. Final authorization repeats those checks and commits before the start transaction. Any admission rejection stops dispatch. A committed attempt remains subject to reconciliation.

V2-006 calls `dispatch` at the launch site and starts the external operation immediately inside `invoke(attempt, token, signal)`. Prepare any asynchronous launcher inputs before entering that callback. `dispatch` calls the database start boundary immediately before `invoke`. In the transaction that writes `started_at`, start calls the trusted resolvers again for configuration, grant and budget policy digests, budget authorization and repository revision. It rechecks the current Goal and approvals, tool manifest enablement, the reservation for the claimed invocation and the exact pending attempt. A failed check leaves `started_at` unset and prevents invocation even when the Goal revision and scope epoch are unchanged. It takes the same lease row lock used to serialize release, checks the lease is held at the same epoch, and uses the database clock to require at least `invokeTimeoutMs` of remaining validity. It records `started_at` with the attempt's existing lease fence and commits. A release, revocation or expiry that wins before start prevents `invoke`. The start commit is the ordering boundary. A subsequent release classifies the attempt as potentially executed and atomically records `unknown` if it still has no receipt, including during the handoff from commit to spawn.

The immutable `EffectFenceToken` carries `leaseId`, `leaseEpoch` and `attemptId` within the attempt's scoped Goal, plan, task, run and logical action. The invocation budget defaults to 30 seconds. The launcher must honor the supplied abort signal and apply the same budget to the spawned process or remote operation. Dispatch skips the callback if commit and transport consume the remaining launch window. A timeout, thrown error or invalid response is treated as `response_lost`.

The receipt transaction confirms a matching reply only for the current Goal plan and execution fence, the latest started attempt with that token, and a held lease at the same epoch that remains valid when the receipt is written. Expiry or loss of the held lease during invocation records `unknown` even for a matching reply. Release writes `unknown` for unresolved attempts bound to its fence, including pending attempts that never reached start. When release has already written `unknown`, `dispatch` rejects with `effect_reconciliation_required` and preserves that receipt. Worker death or a failed receipt write can leave a durable attempt without a receipt. That pending record requires the same reconciliation as `unknown`. Attempts carried forward from before migration `0005` remain unresolved and can use authoritative reconciliation.

Call `Effects.reconcile(context, attempt, readback)` with authoritative readback for the exact scoped attempt. A single match records `confirmed`. `proven_absence` records `absent` and must establish that the original invocation cannot still apply the effect. An ambiguous result records `quarantined` for operator resolution. Unavailable readback leaves the attempt unresolved. A pending, `unknown`, `quarantined` or `confirmed` attempt blocks further dispatch for the same logical action. Only `absent` permits a subsequent attempt with the next sequence, a new attempt ID and reservation, and current authority. A replacement execution gets a new execution run. A fix round identifies the repair cycle and can retain its authorized session, tree and run. Reserve a separate invocation per actual billable call.

An expired lease fences the slot until a trusted process-stop receipt permits release. A material replan fences affected and dependent work and every task lacking proven equivalence. Apply the fence, retain historical approvals/findings and require replacement approval in the same revision-guarded command. A neutral impact refreshes evidence and schedules repeat checks. Use W2, A6 and A7 as deterministic recovery fixtures.

### Outbox delivery

`claimNext(broker, context, goalPath, { workerId, leaseMs })` considers only the earliest unacknowledged event for that Goal. It returns the committed event, worker ID and a fresh claim token, or `null` when that event is locked, actively claimed or absent. Workers can claim and deliver events for other Goals concurrently. Run delivery outside the database transaction, then call `ackDelivery(broker, context, goalPath, { eventId, workerId, fencingToken })`. It returns `true` only when that claim writes the first ACK before expiry. A crash, expiry or lost delivery reply can cause another delivery of the same `eventId`. Receivers use that ID to deduplicate.

### Usage and restore

Usage writers append settlement, linkage and reconciliation to the reservation identity. Enforce uniqueness of the settlement per invocation and routed request per billing account in persistence. Duplicate receipts do not create a charge. Conflicting receipts go to reconciliation. Provider settlements verify each reported counter against the receipt fields. A counter omitted from every receipt stays unknown, and a reported zero requires a receipt with zero. Multiple receipts for one invocation must agree on shared counters. CLI-reported units remain reported. Cache and reasoning categories retain subset semantics and unknown remains distinct from zero. A Claude CLI list-price figure is a sourced estimate. Report a known subtotal with reported and missing coverage. Downstream budget owners pause when exposure cannot be bounded.

On incompatible upgrade or restored stale bindings, fence protected writes, retain original bytes and restore the matching reader or complete a versioned migration. Replay current denials and reconcile before reopening. The V1 approval vectors cover byte and digest preservation for copied data. The G7 rehearsal owns restore of V1 processes, untouched V1 journals and Telegram offsets, plus receipt reconciliation. G1 tests use synthetic authority snapshots and no live services.

## Core acceptance evidence

Each ID below is a `#4:` register suffix. “Local” records worktree evidence. Exact-head CI, integrated E2E and independent review require the group revision and their own receipts.

| Register suffix | Evidence |
| --- | --- |
| Acceptance criteria / 1.01 | Local · W1, A1 and A3 validate external records and decision/dispatch inputs |
| Acceptance criteria / 1.02 | Local · A2 and A5 reject malformed or forged reasoning and critique |
| Acceptance criteria / 1.03 | Local · W2, W4 and A5 reject invalid transitions |
| Acceptance criteria / 1.04 | Local · W1, W3, U1 and the wire compatibility rules above |
| Acceptance criteria / 2.01 | Local · W3 verifies V1 source/role/repo/ACL/route digest vectors; A3 covers high-risk authorization |
| Acceptance criteria / 2.02 | Local · A3 admits only the current authenticated Owner decision; A7 rechecks it on replay |
| Acceptance criteria / 2.03 | Local · A2 rejects stale checkpoints, artifacts and evidence |
| Acceptance criteria / 2.04 | Local · A6 fences material changes and preserves prior approval and findings |
| Universal Definition of Done / 1.01 | Local · aggregate check, `typecheck`; exact-head CI receipt pending |
| Universal Definition of Done / 1.02 | Local · aggregate check, `lint`; exact-head CI receipt pending |
| Universal Definition of Done / 1.03 | Local · aggregate check, W2, W3 and U1–U3; exact-head CI receipt pending |
| Universal Definition of Done / 1.04 | Local · aggregate check, W1–W4, A1–A7 and U1–U3; exact-head CI receipt pending |
| Universal Definition of Done / 1.05 | Open · A7 supplies contract replay; consumer integration, E2E and exact-head receipts are pending |
| Universal Definition of Done / 2.01 | Open · A5 proves the closure rule; integrated P0/P1 finding ledger and tested-head review are pending |
| Universal Definition of Done / 2.02 | Local · A3 rejects approval bypass |
| Universal Definition of Done / 2.03 | Local · A3, A4 and A6 reject authority outside the approved plan |
| Universal Definition of Done / 3.01 | Local · A1–A4 and the trusted boundary above; topic review pending |
| Universal Definition of Done / 3.02 | Local contract evidence · A7, W1 and U1–U3; emitted operational signals require V2-023 |
| Universal Definition of Done / 3.03 | Local · W2, A6 and A7 exercise the recovery procedure |
| Universal Definition of Done / 3.04 | Local · W3 and the compatibility/rollback procedure above |
| Universal Definition of Done / 4.01 | Open · integrated-head independent Sol review pending |
| Universal Definition of Done / 4.02 | Open · required integrated-head CI pending |
| Universal Definition of Done / 4.03 | Open · G1 feature-branch PR to develop pending |
| Universal Definition of Done / 4.04 | Local · branch/ref inspection for this task; group PR provenance pending |
| P0 Multi-product contracts — #31 #32 #36 #37 / 1.01 | Local · W1 discriminates roots and hierarchy, A1 checks bindings |
| P0 Multi-product contracts — #31 #32 #36 #37 / 1.02 | Local · W1 exercises scoped Brain, memory, source and document lineage |
| P0 Multi-product contracts — #31 #32 #36 #37 / 1.03 | Local · W1, A3 and A4 exercise versioned grants and capabilities |
| P0 Multi-product contracts — #31 #32 #36 #37 / 1.04 | Local · W1 and A1 verify tenant-scoped Goal, Plan and Task |
| P0 Multi-product contracts — #31 #32 #36 #37 / 2.01 | Local · A2 rejects model-supplied tenant and Brain ownership |
| P0 Multi-product contracts — #31 #32 #36 #37 / 2.02 | Local · A1 and W1 reject missing or mismatched scope |
| P0 Multi-product contracts — #31 #32 #36 #37 / 2.03 | Local · A4 rejects widened or unauthorized delegation |

Use these fixtures again in V2-029, 030, 031, 035 and 036. PostgreSQL RLS, provider metering, durable callback receipt, connector execution and real product provisioning require their consuming tasks' receipts.
