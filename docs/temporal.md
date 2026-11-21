# V2-005 Temporal Goal lifecycle

## Topology and entry points

Use a dedicated Temporal namespace for each V2 environment, with no V1 poller or V1 credentials in the composition. The Goal workflow ID hashes environment, organization, workspace, product and Goal ID. Control and reasoning queues hash the same environment and product scope and carry a queue protocol version. The gateway and workers are trusted Temporal clients. Authenticate CLI/API/Telegram requests through the G1 adapter before using the gateway. Keep Temporal's endpoint private.

[GoalIngress](../src/temporal/ingress.ts) submits through G1 `Commands` and then sends a sequence-only wake. The gateway calls `flush` on startup and on its relay timer. `flush` retries committed wakes, and the workflow checks the G1 outbox independently every 15 seconds. `status` exposes the last projected phase, sequence, command revision, lag and admission or fence for the selected product and Goal. A duplicate command returns the original receipt. An out-of-order or duplicate wake gives the workflow no extra work to admit.

The workflow serializes phase changes and starts a reasoning segment only when its ordered cursor matches the live application head. Control and reasoning run on separate workers. The `RunReasoning` adapter owns read-only execution, invocation reservation, checkpoint and artifact persistence, and process cleanup. It returns a checkpoint and any wait as references. It reports real progress and handles the Activity cancellation signal. Its stable command ID follows the Goal and the ordered turn. A global PostgreSQL partial unique index allows one live reasoning claim across product queues and worker processes. The adapter returns success after it can prove the process exited. If heartbeat, cancellation or transport leaves exit uncertain, the slot remains occupied until a trusted reconciliation proves exit and effect disposition. A stale segment cannot publish its result after a conflicting command. G1 checkpoint and usage writes can advance the application journal without invalidating that segment.

A question or handoff ends the segment. The workflow owns the wait and deadline. An answer needs the exact reference and wait epoch, current revision and authenticated Goal Owner. Store question wording/options, answers and handoff authority outside Temporal. An elapsed deadline issues a stable ordered command. Approval follows G1's authenticated decision and exact plan, grant, budget and configuration checks. Ordered admission repeats those live checks under the Goal lock. The gateway never opens admission. A material replan, rejection, cancellation or stop can close it immediately. Reconciliation for a material replan is part of admission and requires a trusted resolver.

The committed V1 parity inventory describes stop/termination, preserved evidence, and quarantine of uncertain work (`goal-termination.js/01`, `goal-termination.test.js/01`, `goal-journal.js/04`). Map `/goal-stop` to `stop`, which pauses without discarding the wait or plan. Resume is a separate Owner command with reconciliation evidence. Map explicit confirmed `/goal-cancel` to `cancel`, which enters `cancelling`, clears the wait and requires reconciled disposition before `finish_cancel` can make the Goal terminal. A Temporal infrastructure cancellation fences the Goal. CLI/Telegram verb routing and V1 supersession of a specific PR are in later groups.

Server and schema image pins are in `src/temporal/topology.ts`. Use separate PostgreSQL databases and logins for app, Temporal persistence and visibility. The fixture applies both versioned schemas with the pinned admin-tools image. PostgreSQL, the Temporal server and admin-tools each use the same 1 vCPU and 1 GiB cap. Testcontainers expresses memory in GiB. For a future Mac service use dedicated data roots, names under `vn.gogo.agentic.v2.*`, and loopback-only ports after collision checks. Candidate ports are PostgreSQL 55432 and Temporal 7233. Keep combined application pools within 16 connections across gateway and workers, using a single shared allocation or sublimits per application login. The fixture uses a PostgreSQL role connection limit in addition to the G1 process limit. Temporal holds its own PostgreSQL connections under separate logins. Caps and history limits are **PROVISIONAL / OWNER DECISION PENDING**. Use the lower measured V1 reserve and stop-trigger sheet before the first co-located deployment, with prior Owner approval for any per-service cap increase.

## History, compatible workers and recovery

Temporal history contains fixed enums, counters, timestamps, digests, a run UUID and hashed queue and Goal identifiers. Activity failures carry fixed messages and codes. The workflow uses no custom search attributes or memo. The provisional reference envelope limit is 4 KiB. The workflow checks its history at safe points and rolls at 4,800 events or 3,750,000 bytes to reserve space below 5,000 events and 4 MiB. Continue-as-new carries the last verified cursor and chain token, wake watermark, pending event reference, wait and phase. The application inbox remains the source for any further pending records. When rollover interrupts a running Activity, its durable claim still governs replacement.

Set each worker build ID to the artifact it actually runs. Use Temporal patches for deterministic workflow changes. Replay recorded history against a prospective build before allowing it to poll a used queue. Keep the previous compatible bundle and queue available for rollback. An incompatible protocol needs a distinct queue version and an explicit migration from the previous queue. Draining stops new polls, bounds the grace period and preserves waits, approvals and in-flight reservations for replay or reconciliation. The fixture exercises changed build IDs and rollback on a compatible bundle. Cross-host version routing and multi-host rolling qualification remain H gates.

Each ordered transaction stores the acknowledgement with the lineage, source fingerprint and rolling cursor token. Extra committed ingress is normally backlog. A matching DB acknowledgement written before the Activity response is recovered by replaying exactly the recorded transition. A later acknowledgement, conflicting token, missing source record, or mismatched lineage fences the Goal and closes admission. The query distinguishes this fence from a pause.

### V2-R01 transition failure and recovery

The recovery state tracks the operation separately from the Goal phase. The workflow retains the prior cursor, lineage and pending fingerprint until PostgreSQL returns the matching ordered projection receipt. Each immutable operation has four logical invocations with 1, 2 and 4 second backoffs and up to three SDK attempts per invocation. The second failed invocation emits an operational warning. Transient fence-write exhaustion allows one additional invocation after 30 seconds. The decision remains provisional per the 2026-11-20 Owner log.

A failure that could involve a reasoning claim moves to control-queue inspection. Inspection locks the Goal, checks the trigger and claim generation, and verifies a matching result receipt before projecting it. A terminal pre-claim failure seals the generation against late claimants. A retained holder, unresolved attempt or unreadable claim keeps dispatch closed while the workflow records the readback obligation. The readback pause is an ordered event. Previously committed controls and evidence-backed disposition can still be projected.

The workflow closes live dispatch as soon as recovery begins. A separate PostgreSQL transaction commits the hold. The next transaction records the incident and one canonical Owner event using the recovery UUID. Launcher-first and control-first reports carry the same UUID. The next reporter retains its audit entry and references the original event ID. The control relay delivers through the fenced outbox. The Owner receiver must durably deduplicate by `eventId` before returning success. Delivery can repeat until the database ACK commits. A recovered transient generates no Owner event. Wiring and verifying durable receiver-side deduplication in the live Telegram adapter requires an Owner-approved operating window.

The operator CLI host passes its verified Owner session and command arguments to `GoalIngress.operatorCli`. Use `list` to inspect the session’s product queue and `redrive <goal-id> <incident-id> <park-generation>` to retry the listed operation during a database outage. An unavailable result identifies a run whose query could not be read. The listing exposes the incident ID, hold and notice receipts, pending sequence, failed operation, safe reason and permitted action. For a repairable failure, call `GoalIngress.redrive` with the listed incident ID and park generation. Each generation consumes one matching redrive and invokes only that failed operation. When disposition is required, submit the authenticated Owner command `resume_blocked` with the matching block ID, current command revision and reconciliation evidence, or use the applicable evidence-backed lifecycle disposition. The ingress relay repairs a lost wake. The workflow projects the preserved command through the disposition receipt and repeats live admission checks before it releases dispatch.

A service cancellation carries intent and any earlier incident across rollover. The successor restores cancellation through the control activity addressed to its exact run. A permanent denial parks that operation for matching redrive. The run remains open while recording or actionable cleanup is pending. A sticky restore mismatch requires joint repair and retains the pending cancellation and divergent histories.

The required `v2-reasoning-trigger` and `v2-workflow-retry-budget` marker checks run before handlers. The entry marker `v2-goal-recovery-driver` selects the recovery driver. Compatible histories without the entry marker replay the previous command sequence. A successor converts the old pending command, incident identity, retry deadline and cancellation intent. An ambiguous legacy reasoning continuation stays fenced for joint repair.

For restore, hold dispatch at the service boundary and restore Temporal and application PostgreSQL from the last jointly verified backup point. Close restored admission through the G1 recovery transaction, replay the external denial journal and verify artifacts. Bring up the isolated compatible workers and inspect the workflow projection. Re-drive a pending exact transition before asking `GoalOrder.verifyRestoredCursor` to check quiescent runs. Compare workflow lineage, command sequence, source fingerprints, phase, wait and token, and reconcile external receipts and active leases. If the histories have diverged, restore to their last mutually verified command and reconcile every accepted command beyond it through the original ingress IDs. Keep the divergent stores as evidence. A missing stable source or uncertain remote effect requires operator disposition. A sticky mismatch has no application reset. Release the service dispatch hold only after reconciliation. Previously executing Goals require ordered reauthorization or a reconciled Owner stop/resume before they can admit new work.

Migration `0007_workflow.sql` follows `0006_effect_start.sql` and adds workflow columns, ordered receipts and durable reasoning claims. It closes existing admission and leaves old event bytes intact. Legacy Goals without lifecycle control metadata need the V2 import/reconciliation path to establish an eligible plan and decision. Roll back to a version-compatible worker bundle with the same schema. An application/schema rollback requires a retained consistent snapshot and the G1 recovery procedure, including accepted commands, external receipts and denials after that snapshot.

## DEV verification

DEV should run from the feature branch after installing and generating the lockfile for the exact manifest pins. Use Node and npm versions from `package.json`.

```sh
npm install --no-audit --no-fund
npm run check
npm run test:it
npm run test:temporal:it
```

CI runs `integration-temporal-lifecycle`, `integration-temporal-workflow` and `integration-temporal-brain` as separate jobs, in parallel with the PostgreSQL and launcher jobs. The lifecycle shard requires at least 23 passing direct suite cases, the workflow shard at least 15 and the Brain shard (F-04 reauthorization through Temporal) at least 1. Each shard requires zero failures, skips and TODOs. The workflow suite includes deadline and rollover tests. For a focused run, use `npm run test:temporal:unit` on the DEV Docker host. The Temporal test commands use the pinned topology. The workflow tests connect to the running container through the SDK and the deadline test uses a short real-time timer. There is no SDK-managed test-server download. The integration lane uses disposable containers and synthetic scope/approval data. Record image digests, Node/npm versions, exact commit, test output, process recovery to the original wait plus three queued Goals, projection lag at stop, Activity attempt history and redacted history scan. Keep direct service addresses, credentials and raw assertion payloads out of shared evidence.

`npm run check` runs the offline language, build and test gate without PostgreSQL or Docker. The pinned-server results require a DEV Docker run. Whole-host reboot requires an Owner window. HA and signed recovery-target rows remain open. A single-Mac run leaves the verdict **NOT PRODUCTION READY**.

## Issue #6 evidence map

The suffixes below are under the exact section names in `docs/ac-register.json`. DEV rows identify the closing test. Their gate stays open until a run receipt exists.

| Section and assertion suffix | Evidence or remaining receipt |
| --- | --- |
| Acceptance criteria / 1.01 | Local `phase order preserves stop, cancel, verification and approval invariants`. DEV `workflow owns the wait deadline` and `continue-as-new carries Owner wait, pending commands and dedupe watermark`. |
| Acceptance criteria / 1.02 | DEV `Process kill preserves same Goal and Owner wait, duplicate delivery and compatible replay` and `Kill after DB transition commit before the response re-drives exactly the recorded turn`. |
| Acceptance criteria / 1.03 | ESLint workflow import guard and local import-boundary fixture in `npm run check`. |
| Acceptance criteria / 2.01 | Local phase order and DEV stop/cancel/restart coverage. V1 `status` maps to `GoalIngress.status`; CLI `show` and task-run compatibility require the downstream CLI adapter and remain open. |
| Acceptance criteria / 2.02 | DEV `Owner approval is ordered, persisted across drain, and stop closes immediately`; G1 A3 and F-05. |
| Acceptance criteria / 2.03 | DEV stale wait rejection, uncertain-slot rejection and restore mismatch tests. G1 A1/A2 check scope and stale evidence. Live reasoning/provider context is V2-006. |
| Acceptance criteria / 2.04 | Local G1 A6, DEV G1 `MaterialReplanPersistsTaskFenceAndKeepsPriorEvidence` and ordered fresh-approval regression. |
| Universal Definition of Done / 1.01–1.02 | DEV installs the pinned SDK packages, records `npm run check` and lockfile. |
| Universal Definition of Done / 1.03–1.04 | Local `npm test` and DEV `npm run test:temporal:unit`. |
| Universal Definition of Done / 1.05 | DEV `npm run test:temporal:it`. Group E2E includes the real reasoning segment from V2-006 and cited result from V2-007. |
| Universal Definition of Done / 2.01 | Pending independent findings and verified P0/P1 closure on the integrated head. |
| Universal Definition of Done / 2.02 | DEV direct `admit_plan` bypass denial and wrong principal in `Owner approval is ordered, persisted across drain, and stop closes immediately`. |
| Universal Definition of Done / 2.03 | G1 A1/A3/A4 and DEV wrong principal, stale wait and ordered admission tests. |
| Universal Definition of Done / 3.01 | History boundary above, local `workflow projections discard even ID-shaped payload data`, DEV `Raw provider, CLI, Personal and Company canaries never enter recorded history`. |
| Universal Definition of Done / 3.02 | DEV process recovery timing, admission projection lag and heartbeat failure history. |
| Universal Definition of Done / 3.03 | Recovery procedure above. DEV outage, commit-response loss and `Restore mismatches fence workflow-ahead and database-ahead histories`. |
| Universal Definition of Done / 3.04 | Migration and rollback procedure above. DEV disposable migration and compatible-build rollback evidence pending. |
| Universal Definition of Done / 4.01–4.03 | Independent Sol group review, required exact-head CI and feature-branch PR to develop are pending group integration. |
| Universal Definition of Done / 4.04 | Verified local feature branch based on `develop@696ae74`. Group integration evidence pending. |
| Production-ready Temporal resilience (P0) / 1.01 | Local `scope-derived queue isolation and envelope and history caps`. DEV topology run. |
| Production-ready Temporal resilience (P0) / 1.02, 1.04 | DEV process-kill test replays recorded history and rolls back the compatible worker build ID. |
| Production-ready Temporal resilience (P0) / 1.03 | DEV heartbeat-loss test preserves the slot through uncertainty, and the approval/drain test preserves ordered state. |
| Production-ready Temporal resilience (P0) / 2.01 | DEV commit-response-loss and duplicate-delivery tests. |
| Production-ready Temporal resilience (P0) / 2.02 | DEV approval/drain and restart tests. |
| Production-ready Temporal resilience (P0) / 2.03–2.04 | DEV heartbeat-loss test, Activity retry bounds and single actual runner invocation. |
| Production-ready Temporal resilience (P0) / 3.01 | DEV process-kill test emits a process recovery baseline with three queued Goals. |
| P0 Production durability DoD / 2.01–2.02 | DEV bounded attempts, lost-heartbeat test and Activity failure history. |
| P0 Production durability DoD / 2.03–2.04 | DEV approval/drain test preserves authenticated approval and the active plan across restart and stop. |

H rows still open are `Production-ready Temporal resilience (P0) / 1.05, 3.02` and `P0 Production durability DoD / 1.01, 1.02`. The Owner names the operator and co-location/reboot windows, approves any higher resource cap, and signs the final steady-state, load and recovery targets after the core baseline.
