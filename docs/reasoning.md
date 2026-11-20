# V2-006 reasoning and read-only launch

## Authority and runtime

The Owner approves the exact read-only tool arguments, files, base revision, route and evidence references through the G1 PlanVersion. The current G1 execution, isolation binding and lease must exist. Trusted ingress provisions the exact Run and attempt for a workflow sequence in `v2.reasoning_requests`. An authenticated Owner starts the turn with `start_approved_reasoning` after V2-005 projects plan admission. Turn selection, notification and entitlement adapters are trusted composition dependencies.

One Activity runs one bounded LangGraph segment. The supervisor hands off to the investigator. The investigator hands off to the independent challenger. A challenger objection survives correction and only that role clears it. Two corrections are allowed before the graph waits. Synthesis requires a cleared challenge. The GoGo sample can start at the investigator and ends at its first handoff or question. Subsequent turns require the accepted checkpoint and a fresh approved invocation. A typed reply contains references and an advisory proposal, question or critique. The reply schema rejects approval and action fields.

The Activity checks the exact revision and grant epoch. G1 artifact RLS rechecks source and document export ACLs under the selected worker principal and purpose. Company export requires the applicable purpose-scoped grant. GoGo's product launcher excludes Personal artifacts. The launch authorization rechecks current and preceding evidence at the #43 start boundary. The immutable snapshot includes only registered and authorized file evidence for the approved commit, with digests rechecked before mounting. See [V2-007 context collection](context.md). The broker never imports scratch data from the filesystem. The checkpoint retains the graph/schema version, Goal scope, sequence, input and evidence refs, grant epoch, route, result and invocation. LangGraph state is rehydrated through these immutable references. Q&A wording and options stay in PostgreSQL.

Temporal sees hashes, deadlines and epochs through the existing V2-005 projection. A handoff recipient's digest and epoch must match the accepted response. Reassignment advances the epoch and keeps the checkpoint and deadline. The deployment adapter must bind a reassignment to the current G1 `reassignHandoff` authority and bind the answer to the scoped authenticated response. The worker finishes only while its workflow proof is current. Material replan closes admission through V2-005 and #43 retains the old execution, attempt and receipts. Scratch expires with its Goal binding. Memory promotion requires a separate review.

## Launch, accounting and recovery

The Activity acquires the provider slot and V1 permit, resolves the snapshot and verifies the Docker daemon, sidecar image, socket probe and auth file before dispatch. Receipt and observation contain safe references. The only agent spawn is the first operation inside the callback passed to `Effects.dispatch`. A failed start authorization never invokes that callback. Release after start transitions the effect into the #43 unknown/reconciliation path. The launcher applies the same abort signal and 45-second budget. Its container has a 40-second watchdog plus a 3-second kill grace. Output is capped at 256 KiB across both streams. Heartbeats contain no content.

The broker makes the G1 reservation, increments the window count and records the intent in one transaction. Every reservation consumes one window call, including uncertain dispatches. The approved maximum is 20 calls and a 5,000,000-microdollar OpenRouter cap per G2 window, **PROVISIONAL / OWNER DECISION PENDING**. This launcher has only subscription CLI routes and reserves zero OpenRouter dollars. DEV's sample window permits one reservation. A CLI reservation represents one supervised invocation. Provider-internal requests and token counts depend on the CLI and provider receipt. The sample records those counters only when reported. Model identity must be reported by the structured CLI response for the pinned route. Requested identity is stored separately. Missing entitlement or identity creates a notified wait or a fenced unknown if the receipt was lost. Budget and provider notices persist for operator delivery.

Each local Docker daemon and pair of shared host accounts uses one mode-0700 operator state directory and one persistent provider-slot database. Take eligible turns across products and retain FIFO order within each product. Queued claims expire if the workflow stops refreshing them. Holds never expire. Every container starts with a private tmpfs and fresh provider session. The agent sees its own snapshot, a single read-only auth file, and the provider-specific socket. Agent networking is disabled. Egress accepts TCP 443 CONNECT to the explicit domain, validates its cleartext TLS SNI, rejects ECH/private DNS answers, and connects to the checked address. The TLS session terminates at the provider.

| Provider | Approved hosts | Shared auth file |
| --- | --- | --- |
| Codex | `chatgpt.com`, `auth.openai.com`, `api.openai.com` | `~/.codex/auth.json` |
| Claude | `api.anthropic.com` | `~/.claude/.credentials.json` |

After a lost Docker client, watchdog exit, identity mismatch or restart with a hold, fence the provider. The operator must verify the original daemon, full container ID, image and turn/attempt labels. Remove by verified full ID and confirm absence on that daemon. An empty lookup alone cannot clear a lost create or establish provider-side absence. Use `reconcileReasoning` with an independently verified stop receipt and the exact attempt. It delegates to `Effects.reconcile`. A persisted verified observation can confirm the attempt. An unset G1 start marker plus authoritative stop can prove absence. A started attempt with missing readback stays quarantined. Reconcile usage from authoritative provider evidence through the G1 ledger. Never rerun the sample or release a quarantined slot solely because the host PID disappeared or was reused.

Apply migrations through `0011_reasoning_recovery.sql` using the existing migration runner before enabling the worker. Roll back by stopping new V2 launches and draining/fencing open turns. Retain the DB, SQLite database, provider receipts and broker state for reconciliation. The previous worker must not consume in-flight V2-006 workflow histories until those Goals have drained or been recovered with a compatible worker. Use V2-005 and G1 restore procedures on an isolated copy for database rollback. V1 has its own journals and polling offsets. Hand back the credential window only after verified container stop.

## Host D6 register

| Host path | UID and reach | Disposition |
| --- | --- | --- |
| Shared provider login | DEV operator UID owns and refreshes the two host auth files. The launcher uses the file owner's UID and one read-only auth mount. | Owner accepted that prompt injection can expose the mounted provider token. No broader host credential access was approved. |
| Docker supervisor and provider slots | DEV operator runs the Docker client against the registered daemon and owns the private snapshot/slot root. The daemon can read its mounts. The agent has no daemon socket. | Verify operator UID, daemon ID, state-root owner and credentials on the installed host. |
| Egress sidecars | Container UID/GID 10001. Each sidecar owns one socket volume and has network access with the domain policy above. Agents mount only that provider volume read-only. | Verify image IDs, network and mounted volumes in DEV. |
| Credential and effect brokers | Trusted worker service identity has scoped PostgreSQL command, export, finance and dispatch privileges. The launcher host account can read the approved auth file. | Record installed worker UID, DB role, key custody and allowed tool grant. |
| launchd and Temporal workers | Installed service UID, plist, DB and Temporal addresses, work roots and environment remain to be registered on DEV. | Operator inventory and Owner disposition pending. |
| V1 polling | V1 host poller UID and original Telegram credentials stay in its existing service. V2 sample uses isolated workflow ingress. | Verify polling continuity and record V1 before/during/after history. |
| Backups and restore | DB/slot backups and key custodian hold recovery reach, including the existing G1 host/DB/decrypted-backup residual. | Confirm actual UIDs, files and key custody in the deployment record. |
| Trusted checks | BE, Mobile, CMS and Agentic ordinary checks use configured runners. Infra host checks, BE Testcontainers Docker lane and native Mobile Xcode/simulator lane each have separate trust and reach. | DEV records actual UID, mounts, credentials, command scope and Owner disposition for enabled lanes. |

V1's existing CLI path still uses the same host account. Its launcher has no verified shared mutex with V2. DEV must keep the selected provider's V1 credential use paused for the exclusive trial, preserve V1 polling, and monitor the approved measured reserve. The deployment adapter returns a live permit only under verified shared exclusion. Measure the remaining service gap and contention on the host of record before using concurrent V1/V2 activity.

## DEV verification

1. Generate and review the lockfile with the two exact dependency pins. Then use `npm ci --no-audit --no-fund` and `npm run check`. The existing offline installation can run local checks, but contains neither LangGraph nor its dependencies.
2. Run `npm run test:it`, `npm run test:temporal:it` and `npm run test:launcher:it` in the Docker-capable lane. The launcher job builds the egress and stub targets from the same digest-pinned base. It uses fake credentials and makes no model call. The PostgreSQL gate is unchanged.
3. On the authorized DEV host run `npm run build:reasoning-images` with `V2_DOCKER` set to the absolute Docker binary and `V2_DOCKER_HOST` to its approved Unix endpoint. Set `V2_EXPECTED_AGENT_DIGEST` and `V2_EXPECTED_EGRESS_DIGEST` to the DEV-recorded Docker image IDs (`sha256:…`). The command prints both built IDs and applies the `v2-006` tags only after both IDs match the recorded pins. During the first build, use the printed candidate IDs for DEV review and recording. The command exits with an error while either pin is missing or differs. After successful verification, set `V2_REAL_AGENT_IMAGE` and `V2_REAL_EGRESS_IMAGE` to the verified immutable IDs or their published registry tag+digest refs. Bring up the proxies with `npm run build:reasoning-images -- proxy`. Refresh the selected provider login on the host under the same exclusive credential window before running.
4. Prepare a mode-0700 state root shared by all V2 workers on the Docker endpoint, and an independently refreshed V1 permit file conforming to the schema in the real-node test. The permit identifies the window and V1 receipt and records baseline, live measurements and stop thresholds. Capture numeric reserve before starting, refresh within 30 seconds and withdraw the permit on threshold crossing or lost monitoring. Approve export of the committed `README.md` of the selected local GoGo repository and point the runner at it.

```sh
V2_REAL_NODE=one-go-go-read-only-node \
V2_REAL_REPO=/absolute/approved-gogo-repo \
V2_REAL_STATE=/absolute/private-v2-broker-state \
V2_REAL_V1_PERMIT=/absolute/live-v1-permit.json \
npm run test:real-node
```

Keep the Docker and image environment variables from step 3. Enable only for the approved DEV window. This runner starts one isolated Temporal/PostgreSQL fixture, obtains one Codex Sol reservation, and can launch one read-only node for up to 45 seconds. It uses the shared Codex subscription and spends **$0 OpenRouter**. A one-use host marker consumes the operator window on entry. A missing served identity or receipt fails the sample and requires readback. Capture the emitted citation digest, served identity, receipt digest, reported counters, V1 measurements and exclusive-window receipt. The test is excluded from CI.

The 2026-11-20 dossier addendum pins the shared agent, egress and stub base to `node:22.22.2-alpine@sha256:8ea2348b068a9544dae7317b4f3aafcdc032df1647bb7d768a05a5cad1a7683f` and matches the agent CLI pins to the V1 host that shares the same auth files, using `@openai/codex@0.167.2` and `@anthropic-ai/claude-code@2.1.328`. The Docker build and launcher integration tests use the pins defined in `src/launcher/pins.ts`. DEV records the built image IDs for `gogo-v2-agent:v2-006` and `gogo-v2-egress:v2-006`. Verify the base's target platforms and the CLI binaries in the built agent, including fresh credential reads and provider receipt formats. The dossier also lists `@langchain/langgraph@1.6.1` and `@langchain/core@1.3.4`.

## Issue #7 evidence

| Register suffix | Worktree evidence or remaining closure |
| --- | --- |
| Acceptance 1.01, 1.03 and 2.03 | Route/epoch, disagreement, stale/revoked citations, poisoned scratch and approval-bypass fixtures. |
| Acceptance 1.02, 2.02 and 2.04 | DB implementation and V1/G1 contracts are covered locally where possible. Exact #43 + workflow + DB restart, replan and approval proof on the new path still needs integration. |
| Acceptance 2.01 | Existing G1/V1 fixtures run locally. Component-entry V1 parity and real CLI layout evidence are pending. |
| Universal 1.01–1.04 and 4.04 | Local strict compile, lint, unit/contract tests and branch status. |
| Universal 1.05, 2.01 and 2.03 | Fresh-install, service lane, real route, complete live scope verification and candidate review receipts are pending. |
| Universal 2.02 | Strict graph reply shape rejects explicit approval and embedded approval fields in unit fixtures. G1 contract tests exercise Owner approval bypass. |
| Universal 3.01, 3.03, 3.04 | Boundary, fake client and recovery fixtures, migration and rollback documented here. DEV physical-stop and reconciliation results remain pending. |
| Universal 3.02 and 4.01–4.03 | Live tracing, exact-head review, CI and feature-branch PR receipts are pending. |
| Brain-aware 1.01, 2.01 and 2.02 | Product/Company evidence uses G1 runtime lineage and export ACLs. Real cited result and new-path grant-revocation integration are pending. |
| Brain-aware 1.02 and 1.03 | Evidence and scratch remain data. Graph reply and workflow tests cover policy/approval rejection. |
| Brain-aware 2.03 | Approved GoGo plan/replan baseline comparison remains pending. |
| Brain-aware 2.04–2.06 | Mac qualification, independent host and simultaneous Product B evidence remain on their assigned gates. |

The reasoning worker uses the broker's artifact key provider to seal observations and checkpoints. Give each product an authorized content key and retain its prior keys for readback. The command binding can read the turn metadata. The evidence binding rechecks the exact sources and their current grants before the worker opens the output. For an upgrade with reasoning content, call `migrate(pool, { encryption, keyId })` with the artifact key provider and the product key selector. Migration 0011 preserves the original wait references, reseals archived checkpoints, and backfills an authenticated settlement receipt and observation digest per invocation. Missing keys roll back the migration. The FORCE RLS archive grants reads to `v2_recovery` for the selected scope. Recovery opens the receipt independently of model output.

V2 had never been deployed at the November 20 cutover. Every pre-fix Temporal history was a test fixture. A worker encountering a replay without `v2-reasoning-trigger` raises the workflow task error `unsupported_reasoning_history` before registering handlers or scheduling work. Operators can identify the affected run in Temporal task failures and recreate the fixture. New runs record the marker and carry the trigger across continue-as-new.

Trusted provisioners bind a pre-plan request to a dedicated read-only plan envelope, task, execution, and lease. An Owner starts that turn from intake, planning, or replanning. The provisioned envelope carries planning metadata and canonical bytes. It leaves admission closed and preserves the Goal's active plan pointer. Register the read-only `reasoning-launcher-codex` and `reasoning-launcher-claude` manifests with their respective provider destinations, `launcher-v1` manifest version, and `reasoning-args-v1` argument schema version. The capability uses the manifest ID, read access, and the `reasoning-launch` purpose. The dispatcher checks the registered manifest hash, grant, active invocation window, and export manifest when it starts Docker.

When an attempt confirms that the pinned route is unavailable, the Goal keeps its turn queued and retains the settled usage. Provision the next immutable attempt in `reasoning_retries` with the same arguments, tool pin, and route. The worker will not reuse the settled invocation. The reasoning worker scans its product and environment for pending notices throughout its lifetime. Each send uses the #43 outbox claim and acknowledgement. Receivers deduplicate on the stable event ID across retries, including after a Goal stops or finishes.
