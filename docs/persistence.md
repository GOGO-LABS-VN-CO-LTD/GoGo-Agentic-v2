# V2-004 PostgreSQL persistence

## Running the checks

The CI integration matrix runs two PostgreSQL slots on Blacksmith Linux when integration is selected for PR heads or pushes to `develop` or `master`.

| CI slot | Focused command | Minimum passing database cases in the named suite |
| --- | --- | ---: |
| `integration-postgres-a` | `npm run test:it:a` | 42 (PostgreSQL + pgvector persistence and restore, E-07) |
| `integration-postgres-b` | `npm run test:it:b` | 11 (PostgreSQL G5 cancellation and publication) |

Each slot requires zero failures, skips or TODOs. The aggregate command `npm run test:it` still runs both suites serially in CI or locally. Run it from the repository root on DEV with Node 22.22.2 and npm 10.9.7.

```sh
npm run test:it
```

Run `npm run check` before the Docker run. The fixture loads the real PostgreSQL driver and Testcontainers on opt-in. The aggregate check stays DB-free and prints the opt-in instruction.

The image and quota constants live in `test/integration/pg-fixture.ts`. DEV records the pulled digest and pins it for the reviewed run. The container quota is 1 vCPU and 1 GiB. The fixture uses serial subtests, one PostgreSQL container and small separate pools. The §5.2 trial cap of 16 combined application-pool connections and all service caps are **PROVISIONAL / OWNER DECISION PENDING**. Operators partition the combined cap among processes, take the smaller measured allowance, and apply the populated V1 stop sheet before co-location.

## Bootstrap and migrations

Use a dedicated V2 application database and separate Temporal persistence and visibility databases. Before running `migrate`, provision the vector extension in `public` and the six `NOLOGIN NOSUPERUSER NOBYPASSRLS` groups (`v2_owner`, `v2_policy`, `v2_provision`, `v2_app`, `v2_runtime_admin`, `v2_recovery`). Grant `v2_policy` and `v2_recovery` to the trusted migration owner `v2_owner` for function ownership assignment. The migrator can assume `v2_owner`, which needs database schema creation permission and creation permission in `public` for the migration ledger. Grant service logins only the runtime groups they use. Remove `v2_provision` from all existing runtime logins and keep it on the separate bootstrap login. Restrict database connection grants and general schema creation to configured service identities. The integration fixture contains executable bootstrap SQL.

| Order | Migration | Contents |
| --- | --- | --- |
| 1 | `0001_identity.sql` | Root hierarchy, memberships, independent deny watermark projection, forced policy boundaries and database fence |
| 2 | `0002_brain.sql` | Brain scopes and keys, source/document ACLs, grant chains and epochs, versioned memories, artifact metadata and pgvector chunks |
| 3 | `0003_control.sql` | Goals, immutable plan versions, active pointer, epochs, approvals, task fences, findings, checkpoints, leases, invocation ledger, inbox/outbox, tool pins and effect receipts |
| 4 | `0005_effect_fences.sql` | Execution lease fencing for effect attempts and expiring outbox claims |
| 5 | `0006_effect_start.sql` | Durable dispatch start boundary for the fenced attempt |
| 6 | `0007_workflow.sql` | Temporal order receipts, projection, restore admission fence and durable reasoning claims |

The G1 review fixes, including F-12, revise migrations 0001–0003 in place because the schema is pre-release and undeployed. Recreate any disposable database initialized from the earlier checksums. The migration runner serializes attempts, checks ordered SHA-256 migration history and applies new SQL in a transaction. A failed migration rolls back DDL and history together. For a released migration, pause writers and retain the current database and deny journal. Prefer a reviewed forward correction. For isolated rollback, restore the previous compatible snapshot under its matching executable and reconcile current denials and acknowledged changes before connecting traffic. Capture both copies’ scoped counts, digests, watermark and effect/receipt sequences. Where V2 accepted actions after the snapshot, account for every accepted command, delivery, unknown effect and abandoned Goal before reinstating V1. Preserve copied original bytes and choose fresh authority when V1 approval equivalence is unavailable. V2-027 owns the deployment importer and handover.

`0005_effect_fences.sql` and `0006_effect_start.sql` preserve the earlier checksums. Stop old dispatchers and outbox workers before applying them. Unacknowledged events start unclaimed and retain their event IDs. Existing effect attempts keep their receipts. Attempts predating `0005` have no captured lease token, and attempts predating `0006` have no durable start marker. Reconcile unresolved legacy attempts by authoritative readback.

### V2-014 forward upgrade and recovery

Before applying `0026_policy.sql`, check three prerequisites. Each one otherwise fails closed:

- The cluster role `v2_runtime_admin` must exist. `0026` grants to it, and the migration aborts without it.
- Every membership that will delegate a grant, issue a root grant, bind an identity or revoke a grant needs the purpose `access-control`. The mutators and `v2.revoke_authorized` refuse callers without it.
- The worker principal that admits plans must have the role `service` on the `worker` channel. The admission guard and `Commands` refuse any other role with `admission_worker_required`. The admitting service principal must also hold live read grants for the plan's critique evidence so it can re-read that evidence during admission.

Apply `0026_policy.sql` with the normal migration list. As `v2_provision`, insert the singleton `v2.deployment` row with the configured environment ID and `rolePolicyDigest` for the release's role policy. Build each `ConnectionBroker` with that environment ID and role policy before starting traffic. Tenant RLS returns no rows while the deployment row is missing or the broker environment or digest differs. Provisioning updates to the deployment row serialize with grant and identity mutations through the recovery gate.

Build `recovery/014` from the S2 revision with `migrate(pool, reasoningKeys, 'recovery/014')`. This appends `0027_policy_recovery.sql`, which revokes execution of delegation, root-grant issuance and identity binding. The environment and digest fences, admission guard, deferred receipt linkage and revocation path remain active. If a later build seeded another policy digest, restore the S2 digest through bootstrap provisioning and record the change before starting the recovery release. Restart with the same recovery list to verify migration history. Once `0027` has been applied, use this recovery build or a later build that includes the same migration and checksum.

S3 adds `0028_policy_facts.sql` for scoped authority reads and verification of the pending revocation receipt. For a database that has applied `0028`, use the S3 recovery executable with the same `recovery/014` option. It verifies the S3 history and appends the same `0027` at the next ordinal.

S4a adds `0029_command_policy.sql` for SQL registration of `goal.redrive` and `replan.record_owner_evidence`, alignment of the `replan.apply` capability action, and an exact linked-receipt check for command replay. The new operations use the existing `command` privilege and require scoped grants. The Goal Owner needs an `execution` purpose and a `control` grant for that Goal to redrive it from the CLI. At `0029` this build stops `recovery/014` with `recovery_014_unapproved_prefix` before applying `0030`, `0031` or `0027`. Recovery from that prefix requires an approved manifest and rehearsal for the exact deployed history, with `0027` at ordinal 28. The `0029` checksum, definer ownership, RLS and execute grants require CODEOWNER review.

## Service boundaries and signals

- `ConnectionBroker` accepts a verified V2-003 `TenantContext`. It reads the authenticated external head inside a PostgreSQL transaction, takes the shared gate lock and sets actor, selected principal, root kind/ID, workspace, product, role, purpose, action, session and epoch transaction-locally. PostgreSQL pool sessions default to a 15-second `idle_in_transaction_session_timeout` and a 30-second `statement_timeout`. Live membership, purpose and scope are checked again by the SQL policies. The session epoch is the membership version. The Goal head tracks its own execution fence, which a material replan can advance while the same current membership continues to authorize the replacement and sibling Goals. Raw SQL is internal to trusted services. The app credential can set custom PostgreSQL variables and must remain inside those services.
- migration 0031 adds `v2.brain_turn_records`, the durable BrainRecord audit of `PostgresBrainAudit` (`src/persistence/brain-audit.ts`). The reasoning worker writes one append-only row per Temporal Activity attempt and participant through its own broker, before the turn uses its Brain outcome. An identical replay is idempotent; a different outcome for the same invocation is `brain_record_conflict`. A write that fails or exceeds its timeout fails the turn closed. The transaction sets `lock_timeout` and `statement_timeout` to its remaining budget and checks the monotonic deadline before committing. The client waits for the COMMIT ACK within that same budget. If the connection hangs, the broker discards it and the sink reads the receipt on a fresh checkout with its own bounded deadline. A matching receipt yields `brain_record_commit_ack_lost`, a different delivery or body yields `brain_record_conflict`, and an absent or unreadable receipt yields `brain_record_commit_unknown`. All three stop the current turn. The production root builds the sink from the reasoning worker's broker and context. The `body` kind must equal `outcome`; a missing or JSON-null kind violates the CHECK. `read(path, participantId)` returns the rows for an exact Goal and participant. `v2_app` may insert and read under `owned(scope, 'command')` and read under `goal_read`; no runtime role may update or delete.
- Migration 0033 adds four forced-RLS registry tables owned by `v2_owner`. Provision the five registry roles as `NOLOGIN NOSUPERUSER NOBYPASSRLS`. Migration rejects direct or transitive membership of `v2_app` or `v2_runtime_admin` in the controller, provisioner, audit or either entry role. Production provisions separate route-writer and credential-writer logins. Supply these logins as `connections.routeWriter` and `connections.credentialWriter` in `createPolicyPersistence`. Each fixture login holds only its own entry role. Route revoke calls `brain_route_close_credentials` under the route controller. The provisioner owns that helper. Both mutations lock the complete route key before the principal key, and each commits its state change with its event.

  Each active route owns one dataset UUID. A source-registration receipt pins its locator. Publication and credential authorization require the document's actual source and current revisions, its ACL and the registered artifact lineage. A document tombstone on any contributor excludes the cohort. Credentials pin the exact grant revision and revoke epoch. A pending native revocation blocks regrant to the same principal across generations until ACK. The app can select credential metadata. Native subjects and credential references stay unique while their mappings retain them.

  The staged manifest must match the pinned Cognee adapter version, API version, ordered operations and enabled modes. Before publishing, the controller compares the stored canonical digest with the manifest from `activateCognee` against the pinned OpenAPI bytes and the endpoint/dataset/generation attestation. The activation command carries that digest in `observedManifestDigest`. PostgreSQL checks it under the route lock on both publish and replay. The D1 integration test exercises that adapter contract with fixture OpenAPI bytes. Native probe and login qualification belongs to D2/D4.

  The immutable issue event binds the invocation and expires within five minutes of server issuance. Consume checks its full tuple, the current credential epoch, live pinned grant, active route, cohort and server time. A scoped boolean lookup of the full 0031 primary key rejects a turn that already has an outcome. Only the lookup's policy role can read the key columns through the registry grant. The worker writes its outcome after I/O. On commit, the first consume returns the digest and authorizes one login. An exact retry returns SQL `NULL`, a different command consuming the same ticket raises `40001`, and a reused command with a changed ticket raises `23505`. Treat a lost commit ACK as spent until reconciled. The consume accepts no client timestamp.

  Operational rollback for 0033 is roll-forward only. Revoke or quiesce active routes, close credential issuance through the registry mutations, retain generations and events for readback, then deploy a build that recognizes the exact ledger checksum. Failed DDL leaves the 0032 prefix intact. Any change to the migration bytes requires a new Owner/CODEOWNER signature.

  **A-06: registry revokes survive restore (migration 0034, build `recovery/033`).** A route revoke and a principal-credential revoke are denial-journal kinds (`revoke_brain_route_generation`, `revoke_brain_principal_credential`) sharing the HMAC sequence with the two older kinds. Runtime logins can no longer execute the 0033 revoke functions. `RegistryRecovery` runs the kind's authorizer on the caller's own login under that kind's entry role. Only `v2_registry_route_writer` may execute the route authorizer, and only `v2_registry_credential_writer` the credential one. Live retries, including a torn witness, re-enter the writer authorizer. The operator can complete a receipted pending through `Recovery.restoreLegacy` on 0034 with admission withdrawn. In one transaction the authorizer takes the recovery lock, the gate row and the route (and principal) key. It checks the CAS, refuses an event ID, derived command ID or root idempotency key that a replay would collide with, writes the receipt and opens the pending command. `Recovery` appends to custody and replays. It never opens a registry pending, and it completes one only with its exact receipt. A route entry signs the credential cohort it closes (`affectedCredentials`), as observed under the route lock. Replay is total over older snapshots. A target absent from the snapshot stays as a tuple tombstone (`replay_outcome='orphaned'`) whose generation or epoch is never reissued. A route in any live state is forced to `revoked`, since `expectedStatus` is only the live CAS. Every signed cohort mapping the snapshot lacks is recorded in `brain_registry_native_revocations`, and that principal gets no new active credential on the registry key while the native debt exists. The projection's typed columns are checked against the signed entry by a table CHECK and by readback. If a route requester is missing from a snapshot, replay records `applied_requester_absent` and an event with a null subject. Later proof uses that recorded outcome even after the requester rejoins. Each restore takes a new registry incarnation, so tickets issued in a snapshot are stale. Audit reads hold the shared gate like every other registry reader.
- The critique ledger attests through a broker of the same kind (`assumeAppRole` on a pool that can assume `v2_app` and `v2_runtime_admin`); migration 0024 replaced the earlier second write connection with `v2.attest_plan_critique`, called inside the authorising transaction.
- `answer_plan_question` remains fail-closed through `PolicyGate` in S4a. The registered `plan.answer` operation is Owner-only. The verified-answer handler requires a worker, the verifier and a dedicated broker with runtime-admin access. Functional acceptance is pending a separate worker operation bound to the exact question, plan digest and verified answer receipt. Migration 0023 retains earlier answers for audit and requires fresh verification before displaying them.
- `v2_app` has scoped grants under forced RLS and owns no table. The definer role reads authorization tables through dedicated policies. `v2_provision` owns privileged ACL, membership and binding writes. `v2_recovery` owns gate updates and the denial projection. Artifacts use per-Brain AES-256-GCM keys supplied by the independent key resolver. The authenticated envelope binds scope, Brain, evidence revision and digest. Provision the ciphertext and its complete contributor set in one transaction. RLS requires a contributor from the artifact’s Brain and evaluates every contributor’s current ACLs, grants, expiry and tombstones for read or export. Memories check the full lineage of the artifacts they reference, including their content reference. Checkpoints record the artifact Brain and recheck every artifact reference under RLS before the checkpoint is readable. Cross-scope Brain resources require an eligible current grant, and the root grantor of a Personal share must own the referenced Brain. The export entry point also requires trusted consent for its destination under the same gate.
- `Commands` locks the Goal head and writes the dedupe result, the next per-Goal event and safe audit metadata with the mutation in one transaction. An exact retry returns the stored event after current authorization and a match to the original linked allow receipt for the command, subject, channel, operation, request and target. A handoff answer retry uses the persisted workflow step immediately before its event. A pre-014 inbox row without a linked allow receipt is denied with `policy_command_receipt_mismatch` after current authorization. Historical business rows remain available under their existing RLS. Approval grants are checked against the full Goal, plan and optional task path in the database. The command broker resolves current effective configuration, grant snapshot and budget policy digests at decision and admission. Audit references carry command ID, actor, principal, purpose, correlation, sequence and digest. Record watermarks, gate transitions, unknown effects, reconciliation and lease failures without content. V2-023 owns emitted operational telemetry and alerting.
- `claimNext` considers only the earliest unacknowledged event for the Goal and uses `FOR UPDATE SKIP LOCKED`. A locked or actively claimed head blocks delivery for that Goal. Other Goals can proceed. The outbox row stores a claimant ID, a fresh token and a database-clock expiry. Delivery runs after commit. `ackDelivery` writes `delivered_at` once in a new transaction for the matching worker and token before expiry. A crash leaves the event eligible at expiry. `deliverNext` uses a 30-second claim and releases its own current claim on a delivery error when possible. Delivery is at least once. Receivers deduplicate by the stable event ID.
- `Effects` commits the attempt and its lease fence, then rechecks authorization. Its separate start transaction resolves live authority again, serializes with lease release, checks the remaining lease against the invocation budget and commits `started_at` before invoking. `invoke` receives the fence token and abort signal. Both `invoke` and reconciliation readback run without a checked-out connection. The receipt transaction verifies the current attempt and lease fence. Release before start prevents invocation. Release after start records `unknown` if the attempt lacks a receipt, and authoritative reconciliation determines the outcome. A lease reaching its deadline still requires an independently verified stop before recycling an execution slot. V2-006 and later G2 consumers use the [dispatch contract](contracts.md#dispatch-contract-for-v2-006).
- Temporal ingress commits workflow command facts with the existing inbox, outbox and audit writes before sending a sequence-only wake. The workflow reads committed facts by sequence and persists its projection and lineage receipts. Wake tracking and projection leave the delivery claim and ACK columns alone. Ordered admission validates the current workflow cursor under the Goal lock alongside the existing approval and live authority checks. Stop, cancellation, rejection, material replan, workflow divergence and restore close admission through the Goal head.

### Export cancellation

`BrainQueries.export` checks consent and reads the visible documents under the denial gate. It calls `emit(document, signal)` once per document in order, with a single five-second deadline for the entire emission. The sink must check `signal.throwIfAborted()` immediately before each write, including after any asynchronous preparation, pass the signal to cancellable I/O, and await the write before returning. Expiry or loss of the checked-out connection aborts the signal and rejects the export. A resumed sink must discard the pending item. The process records a failed export on stderr with the Brain ID and no document content. Items already delivered before cancellation can remain at the destination.

## Document replacement and derived data

Set `documents.document_revision` on initial provisioning. Advance it on replacement, including when a later version has the same digest as an earlier one. PostgreSQL derives `document_digest` from the document body, rejects backward revisions and requires a revision advance when the digest changes. Publish the replacement and its ACL changes in one transaction. An ACL-only change uses the ACL epoch and keeps the document revision.

Capture each scoped document ID, revision and digest from the bytes used to derive a row. Chunks store this lineage beside their lexical terms and embedding. Memory versions pin their document revision and the digest in their embedded document. `artifact_documents` pins each contributor’s document revision and digest as well as its source revision. Forced RLS requires the pinned revision and digest to match the current document and checks the live source and document ACLs before ranking, reading or exporting derivatives. Re-derive from the current content and insert new chunk, memory or artifact versions. Reuse a chunk ordinal under the new document revision. Keep stale jobs bound to the revision they processed.

## Restore, custody and erasure

Take encrypted application and Temporal backups at a recorded common recoverable watermark. Keep the signed denial log, authenticated high-water witness, signing key, and separately wrapped per-Brain keys outside those restore sets. Assign custody for an independent encrypted copy. The local G1 file adapter protects integrity with an HMAC chain, increasing sequence and fsynced log and witness. Reading a missing, damaged or stale witness fails closed. G1 assumes a single active database and one authoritative journal directory. Custody must protect the witness from rollback alongside the log. Recovery of both from an older common copy cannot prove the latest acknowledged denial. This adapter rereads the journal for each authority check and requires measurement before scaling.

A deny closes the database-wide gate and records a pending command before external append. It confirms the journal and witness on durable storage, replays the projected denial, verifies the watermark and then reopens. Replay can restart from the last projected entry. If the file writer dies with its exclusive lock file present, independently verify writer death and ownership before removing that lock. Resume the same pending command. A partial journal record, missing scope, unavailable witness or unexpected hash needs custodian reconciliation while the gate stays closed. Preserve the affected records and error evidence.

**Restore runbook (A-06).**

1. Before restore, isolate the target outside the backup set. Revoke admission (for example `REVOKE CONNECT ON DATABASE <target> FROM PUBLIC` and any role grants) from every serving login, terminate and drain their sessions, and grant connection to the recovery identity only. Record the restore ID, target and approved build. A normal-build restart, even with equal journal and DB heads, must fail to connect during this window. The PG rehearsal `F-07 runbook rehearsal` shows this.
2. Run the recovery build (`migrate(pool, keys, 'recovery/033')`), which accepts exactly the 31-row (through 0033) or 32-row (through 0034) pinned ledger and fences the gate with a new incarnation. Then run `Recovery.restoreLegacy` with the reconciliation callback for schemas through 0034. For a pending registry or policy grant revoke, verify the exact receipt. Append at the expected snapshot head or verify the identical entry in its projected or next slot. Repair a torn witness only for the identical next entry after the witnessed snapshot prefix.
3. Issue a restore receipt binding target, restore ID, registry incarnation, journal head (sequence and hash) and build ledger digest. Re-grant admission only after the custodian has checked that receipt. A failure, timeout or restart in between keeps the target closed.
4. A stale `writer.lock` left by a crashed journal writer blocks the retry with `EEXIST`. Remove it only after independently verifying that the writer is dead. A log entry written without its witness (`journal_unwitnessed_tail`) is completed only by the same pending command.

**0035 · D2 credential issuance.** Provision `v2_brain_receipt_definer`, `v2_brain_issuance_definer`,
`v2_brain_inventory_definer`, `v2_brain_inventory_verifier`, `v2_brain_broker` and `v2_brain_ingress`
as `NOLOGIN NOSUPERUSER NOBYPASSRLS` roles without other memberships. Give `v2_owner` membership in
the three definer roles for function ownership assignment. Provision one separate verifier login that
inherits only `v2_brain_inventory_verifier`. Keep the login secret mounted in the verifier process only.

The normal ledger has 35 rows. `recovery/033` keeps the 31/32-row cut through 0033/0034.
`recovery/035` accepts the pinned 32/33-row cut through 0034/0035. `recovery/036` accepts the pinned
33/34-row cut through 0035/0036. `recovery/037` accepts the pinned 34/35-row cut through 0036/0037.
Each cut asserts the restore fence before commit. For a 32-row snapshot targeting 0037, run
`recovery/035`, `recovery/036`, and `recovery/037` in order with admission closed throughout.
For a 0033 snapshot run `recovery/033` first, with admission withdrawn. Use `Recovery.restoreLegacy` for
schemas through 0034. Keep worker, broker and ingress quiesced and discard in-memory tickets, JWTs,
handles and nonces at restore.

The custodian supplies canonical signed bytes v1 and a detached binary Ed25519 signature. Install
`/etc/gogo/brain/inventory-pin.json` as `root:root 0444` in a `root:root 0755` directory on a read-only
mount outside PostgreSQL, Temporal and backups. The JSON fields are `environment_id`,
`inventory_digest` (lowercase SHA-256 of signed bytes), `public_key_spki` (base64 DER), and `key_id`
(lowercase SHA-256 of SPKI DER). Owner keeps the signing key offline or in an HSM.
During `Recovery.restore`, finish cohort and native-debt reconciliation, then pass the callback's
`{ head, incarnation, challenge }` as JSON to the separate verifier process. The verifier returns the
proof on stdout after its transaction commits.

```sh
node dist/production/src/persistence/brain-inventory-commission.js \
  "$verifier_dsn_file" "$inventory_file" "$signature_file" "$challenge_file"
```

From 0035 onward, `Recovery.restore` commits a checked receipt with the common gate closed. After receiving its
successful return, retain the returned receipt and its confirmation key. Call `Recovery.confirmRestore(receipt)` to recheck the witness, deployment pin,
projection and current challenge and open the common gate. If restore loses its ACK, restart restore
with a fresh challenge. If confirmation loses its ACK, retry confirmation with the acknowledged receipt.
Key rotation is quiesced and signs identical bytes with the replacement key. Deploy the new pin and
signature together and run reconciliation again. Changing the mapping set needs a new commissioning
decision. Empty inventory requires its own signature and pin.

D2 ships dormant. The five SQL entry points require deployment approval bound to the acknowledged
receipt for the current incarnation, plus nonempty signed inventory and the matching deployment digest.
`brain_issuance_proof_id` defaults to NULL and restore never authorizes a new proof ID for serving.
An SQL caller can commit a policy allow and its invocation binding when ticket issuance returns NULL.
Retain both rows for policy audit. Count issuance only from `brain_read_tickets`. The committed receipt's
transaction ID prevents later minting. The TypeScript issuance path rolls the transaction back on denial.
Only CI positive controls set the deployment approval. D2b owns the authenticated broker and ingress, transport and activation.
S-09 continues to govern D1 admission.

D2b-1 (migration 0036) binds consume to the mTLS peer: the broker passes the pinned `{workerLogin, workloadId}`
to `consume_brain_read_ticket_v2`, which compares the ticket's login under `lock_brain_worker_binding` (`FOR SHARE`
on the roster row); the broker can no longer execute the 0035 consume. The D2b-1 fixture proves mTLS, framing
and the SQL boundary only. Its CA builder and worker client share one UID, so it does not prove broker key custody.
Owner decision 2026-11-25: that proof moves to D4 on the deployed topology — the worker UID is refused when it opens
the broker key, and the key sits on a broker-only tmpfs owned by the broker UID with mode `0400`.

D4 owns the remaining broker findings from #136. S-02 covers the roster rebind between consume and
issue commits. S-03 covers key custody and symlink handling. S-04 covers admission capacity before
the TLS handshake. S-06 requires a new migration to drop the old consume overload (0035) and the old
`claim_brain_forward` overload left after 0037, after dependency and privilege checks. The transport
work in #143 owns S-05, the redirect and runtime environment-proxy oracle.

Open from the #142 security review (P3). Any database login can take the dispatch slot advisory
locks, because they are ordinary advisory locks; the effect is fail-closed (dispatch refuses before
claim), like the 0035 bigint fence keys, and D4 qualifies it with the deployed login set. Refusing to
arm currently holds because no production path wires the prepared dispatch or a sender; D2b-3 or #143
adds an explicit code-level guard before any factory can arm.

**0036 · Broker peer binding.** Stop accepting requests and drain the old broker before migrating.
Migration 0036 revokes broker access to the previous consume function in the same transaction that
grants access to `consume_brain_read_ticket_v2`. Start the updated broker before reopening requests.
It passes the pinned mTLS worker login and workload to PostgreSQL. Consumption requires an exact login
match and locks the matching roster row through commit. Broker login I/O starts after the consume COMMIT ACK.

**0037 · Ingress peer binding.** Drain old ingress before the upgrade. Migration 0037 grants
`v2_brain_ingress` access to `claim_brain_forward_v2` and revokes its access to the previous
claim in the same transaction. The new function compares the ticket login with the pinned mTLS login
and holds a matching roster row share lock through claim commit. The 0035 and 0036 bytes stay pinned.
Owner and CODEOWNER sign the exact 0037 bytes, upgrade, and privilege evidence.

**D2b-2 · Prepared dispatch (CI only).** The Testcontainers PostgreSQL 17 suite starts with
`max_prepared_transactions=8` and verifies the version, capacity, and pinned image reference.
Claim commits on its own pool before dispatch takes the recovery gate share lock and three
transaction advisory locks. Dispatch resets the role to its provisioned login before PREPARE.
The same ingress login resolves from the same database outside a transaction. A full one-shot handoff
disarms writes and commits the prepared transaction before waiting for the response. An ambiguous
PREPARE ACK leaves the durable journal entry for recovery and retires the connection, with zero arms.
A caller abort after a certain PREPARE ACK closes the sender first and resolves on the checkout that
owns the prepared transaction; that checkout ignores the caller signal from PREPARE onward.
The production listener denies search by default while the sender and guard are pending.

Configure the same `maxInFlight` on every ingress replica of the application database. Keep it below
`max_prepared_transactions` and leave headroom for other users of 2PC. Dispatch reserves one
database-wide transaction advisory slot before it can claim a handle. PREPARE transfers the lock to
the GID, so ambiguity or backend loss keeps the slot while the prepared transaction exists.
PostgreSQL releases the slot when that XID ends. Rechecking an absent GID has no effect on later
reservations. Keep a connection available for recovery when dispatch and claim are busy.
The supervisor provisions a private durable journal directory and records the GID, database, owner,
XID, VM incarnation, sender ID, and cgroup before PREPARE.
Reconcile a prepared GID against the exact journal and PostgreSQL catalog with the original login.
After irreversible sender fencing, roll back the orphan and re-check the catalog if resolution ACK
is lost. A live or unverifiable sender, unmatched catalog entry, or foreign GID keeps its locks.
Escalate held GIDs to the Owner with metadata only. Recovery never reconstructs or replays a search.

DEV requires separate Owner approval for enabling 2PC on the application PG, capacity and restart
planning, stale-GID monitoring, same-login credential custody, and the verified supervisor fence.
Keep service admission closed until the serving requirements below are satisfied.

For audit readback with authorized access to the three tables, look up the policy decision by ID. A NULL
`ticket_id` records the absence of issuance for that decision.

```sql
SELECT p.decision_id, p.outcome, t.ticket_id
FROM v2.policy_decisions p
JOIN v2.brain_read_receipt_bindings b USING (decision_id)
LEFT JOIN v2.brain_read_tickets t ON t.policy_decision_id = p.decision_id
WHERE p.decision_id = $1;
```

**S-09 · D1 serving gate.** A-06 retains each orphan generation or epoch permanently. A missing route generation can prevent staging a successor for that registry key. An outstanding native revoke prevents issuing active credentials to that principal on the key, including on later generations. During restore reconciliation, inventory orphan projections and native debt by deployment, caller scope, brain scope, brain, generation, principal and epoch. Keep D1 admission withdrawn until the Owner signs the inventory, custodian, baseline evidence and disposition. Affected keys must remain excluded from serving. If a required key cannot be retired, D1 stays closed until a recovery-only resolution with a durable receipt, journal entry, exact native ACK and a second restore has been demonstrated. Manual edits to tombstones, debt or generation counters invalidate reconciliation.

**0033 baseline (pre-journal revokes).** A database that ran 0033 before this build may hold revokes that never reached the journal, and a snapshot taken before such a revoke would reopen the binding. Before cutover, enumerate every route generation with status `revoked` and every credential epoch with status `revocation_pending` or `revoked` whose marker came from the 0033 entry points. Import each one through the same journal with `baseline: true`: a route with `expectedStatus: 'revoked'`, a credential with its expected epoch. The authorizer accepts a baseline only for a target that is already revoked and has its own 0033 revoke event. If the authoritative source for that history is missing, retire the old bindings instead: revoke every generation and credential of the affected registry keys through the journal and provision new identities after verification. Keep D1 unserved until one of the two is done and evidenced.

Restore into a disconnected target. Keep every reader, indexer, exporter and dispatcher offline, even if watermarks happen to agree. Use the schema-specific restore procedure above with a trusted reconciliation callback. It persists `restore_required` before replay begins. Only a successful reconciliation and authenticated watermark check clear that state. A retry of a pending denial through `Recovery.apply` cannot reopen a restore that failed reconciliation. Verify the external witness and replay denials, then reconcile the common Temporal/DB watermark, commands, counts/digests, artifacts and keys, active bindings, leases/epochs and observed remote effects. Rebuild indexes and probe reads and fresh exports as old principals. Reopening requires successful reconciliation while the gate is closed. Process restore uses the shared gate, but cluster handover and independent recovery also require operator-controlled exclusive admission and separate credentials.

Keep immutable audit, approved plans and history to safe IDs, hashes and control facts. Deny protected derivatives immediately via ACL and tombstone lineage, and purge or rebuild them under their store owner. The downstream store registry covers source bytes, vectors, chunks, summaries, memories, caches, previews, reasoning checkpoints, scratch, transcripts, artifacts, CLI sessions, worktrees and exports. Record provider purpose, consent, retention and deletion requests for external copies. Destroy wrapped Brain keys under the independent key custodian and preserve evidence of destruction outside backups. Encrypted individual-document backup copies expire under the Owner-approved retention window. Physical cleanup completion and recipient deletion are separate from durable denial.

Persisted Brain payloads and search rows inherit document revision checks through their stored lineage. Goal and audit records keep control facts and references whose payloads are checked on dereference. When downstream stores materialize document-derived bytes, carry the same revision and digest for every contributor. Invalidate summaries, caches, previews, scratch, transcripts and resumable or exported copies through the store registry. Reconcile backed-up copies before reopening or rebuilding.

No numerical backup interval, retention or erasure period is adopted by this work. Owner inputs are backup and key custodians, independent recovery destination and access, backup interval and retention/erasure windows, recovery workload and measurement window, and final RTO/RPO and resource limits.

## #5 assertion evidence

The table uses the exact suffixes after `#5:` in the AC register. Test source links point to the current worktree. The cited PostgreSQL test, its ingress fixture, and the persistence and migration source trees match the CI receipt revision. PostgreSQL receipts are historical. PR #145 run 45850774671, shard `integration-postgres`, tested `bc85ad5e9e79941350d669f5862c0ae543c8d9af` and reported 308 TAP passes and 142 database cases. The G1 F-12 replay reported 21 TAP passes. Exact-head CI and independent review remain OPEN. [ci-145-pg-hunt3.log:42](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L42), [ci-145-pg-hunt3.log:2428](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L2428), [ci-145-pg-hunt3.log:2465](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L2465), [it-f12-after.log:133](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L133).

| Assertion suffix | Evidence or outstanding receipt |
| --- | --- |
| Acceptance criteria / 1.01 | Historical PG · [`LostReplyRestartDuplicateCommandAndOrderedOutbox`](../test/integration/postgres.test.ts#L1972) ([ci-145-pg-hunt3.log:1329](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1329), [it-f12-after.log:58](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L58)) |
| Acceptance criteria / 1.02 | Historical PG · [`PreCommitAbortDuplicateEventAndCompetingWriters`](../test/integration/postgres.test.ts#L1291) ([ci-145-pg-hunt3.log:1218](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1218), [it-f12-after.log:46](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L46)), [`LostReplyRestartDuplicateCommandAndOrderedOutbox`](../test/integration/postgres.test.ts#L1972) ([ci-145-pg-hunt3.log:1329](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1329), [it-f12-after.log:58](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L58)) |
| Acceptance criteria / 1.03 | Historical PG · [`LostReplyRestartDuplicateCommandAndOrderedOutbox`](../test/integration/postgres.test.ts#L1972) ([ci-145-pg-hunt3.log:1329](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1329), [it-f12-after.log:58](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L58)) |
| Acceptance criteria / 1.04 | Documented above · common recovery watermark, replay-before-open and Owner recovery target selection |
| Acceptance criteria / 1.05 | Documented above · deny-before-cleanup, encrypted backup expiry and Owner retention selection |
| Acceptance criteria / 2.01 | Local · contract W3. **OPEN** — integrated copied-data/V1 parity at the production entry point |
| Acceptance criteria / 2.02 | Local · A3. Historical PG · [`OwnerApprovalCheckpointMissingArtifactAndAtomicUsage`](../test/integration/postgres.test.ts#L1918) ([ci-145-pg-hunt3.log:1323](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1323), [it-f12-after.log:52](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L52)), [`StaleLeaseAndDispatchBoundaries`](../test/integration/postgres.test.ts#L2095) ([ci-145-pg-hunt3.log:1371](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1371), [it-f12-after.log:64](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L64)), [`EffectAttemptIsCommittedBeforeDispatchAndLostReplyRequiresReadback`](../test/integration/postgres.test.ts#L2651) ([ci-145-pg-hunt3.log:1486](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1486), [it-f12-after.log:83](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L83)) |
| Acceptance criteria / 2.03 | Local · A2. Historical PG · [`OwnerApprovalCheckpointMissingArtifactAndAtomicUsage`](../test/integration/postgres.test.ts#L1918) ([ci-145-pg-hunt3.log:1323](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1323), [it-f12-after.log:52](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L52)) |
| Acceptance criteria / 2.04 | Local · A6. Historical PG · [`MaterialReplanPersistsTaskFenceAndKeepsPriorEvidence`](../test/integration/postgres.test.ts#L3330) ([ci-145-pg-hunt3.log:1643](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1643), [it-f12-after.log:89](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L89)) |
| Universal Definition of Done / 1.01 | Local · `typecheck` and `build`. Exact-head CI pending |
| Universal Definition of Done / 1.02 | Local · `lint`. Exact-head CI pending |
| Universal Definition of Done / 1.03 | Local · broker and journal unit tests. Exact-head CI pending |
| Universal Definition of Done / 1.04 | Local · W1–W4, A1–A7 and U1–U3. Exact-head CI pending |
| Universal Definition of Done / 1.05 | Historical PG shard run 45850774671 · [ci-145-pg-hunt3.log:2465](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L2465). **OPEN** — exact-head container run and applicable integrated E2E receipts |
| Universal Definition of Done / 2.01 | Open · tested-head P0/P1 ledger and independent confirmation |
| Universal Definition of Done / 2.02 | Local · A3. Historical PG · [`OwnerApprovalCheckpointMissingArtifactAndAtomicUsage`](../test/integration/postgres.test.ts#L1918) ([ci-145-pg-hunt3.log:1323](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1323), [it-f12-after.log:52](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L52)) |
| Universal Definition of Done / 2.03 | Local · A3, A4 and A6. Historical PG · [`CrossTenantJoinExportBackgroundJobAndCompositeParents`](../test/integration/postgres.test.ts#L582) ([ci-145-pg-hunt3.log:261](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L261), [it-f12-after.log:28](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L28)), [`StaleLeaseAndDispatchBoundaries`](../test/integration/postgres.test.ts#L2095) ([ci-145-pg-hunt3.log:1371](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1371), [it-f12-after.log:64](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L64)), [`EffectAttemptIsCommittedBeforeDispatchAndLostReplyRequiresReadback`](../test/integration/postgres.test.ts#L2651) ([ci-145-pg-hunt3.log:1486](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1486), [it-f12-after.log:83](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L83)) |
| Universal Definition of Done / 3.01 | Local broker and journal unit tests. Historical PG · [`F-04 SQL approval grants are bound to the full Goal, plan and task path`](../test/integration/postgres.test.ts#L1268) ([ci-145-pg-hunt3.log:1212](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1212), [it-f12-after.log:40](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L40)). **OPEN** — exact-head policy receipt and review |
| Universal Definition of Done / 3.02 | Historical PG · [`LostReplyRestartDuplicateCommandAndOrderedOutbox`](../test/integration/postgres.test.ts#L1972) ([ci-145-pg-hunt3.log:1329](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1329), [it-f12-after.log:58](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L58)) · **OPEN** — V2-023 operational signal/trace receipt linked to the issue and run |
| Universal Definition of Done / 3.03 | Local · `BrokerFailsClosedOnWatermarkMismatchMissingAuthorityAndAbortedWork`, `JournalIdempotencyIntegrityAndInterruptedWitness`. Historical PG restore · [`RestoreBeforeTombstoneStillDenies`](../test/integration/postgres.test.ts#L4978) ([ci-145-pg-hunt3.log:1903](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1903), [it-f12-after.log:101](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L101)). **OPEN** — exact-head integrated restore receipt |
| Universal Definition of Done / 3.04 | Documented above · ordered migrations, transactional failure and rollback procedure. Reviewed reproduction pending |
| Universal Definition of Done / 4.01 | Open · independent integrated-head Sol review |
| Universal Definition of Done / 4.02 | Open · exact-head CI and dependency lock regeneration |
| Universal Definition of Done / 4.03 | Open · group feature-branch PR to `develop` |
| Universal Definition of Done / 4.04 | Local · feature worktree at `6ace3f0` with no Git writes. Group PR provenance pending |
| P0 Tenant/Brain persistence — #31 #32 #33 #35 #36 / 1.01 | Historical PG · [`CrossTenantJoinExportBackgroundJobAndCompositeParents`](../test/integration/postgres.test.ts#L582) ([ci-145-pg-hunt3.log:261](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L261), [it-f12-after.log:28](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L28)) |
| P0 Tenant/Brain persistence — #31 #32 #33 #35 #36 / 1.02 | Historical PG · [`CatalogForcedRLS and MissingContextPoolReuse`](../test/integration/postgres.test.ts#L451) ([ci-145-pg-hunt3.log:224](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L224), [it-f12-after.log:10](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L10)), [`PersonalRowInvisibleToCompanyAdminRole`](../test/integration/postgres.test.ts#L539) ([ci-145-pg-hunt3.log:248](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L248), [it-f12-after.log:16](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L16)), [`SharedRowDeniedAfterRevocationWithAppCheckRemoved`](../test/integration/postgres.test.ts#L4915) ([ci-145-pg-hunt3.log:1884](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1884), [it-f12-after.log:95](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L95)) |
| P0 Tenant/Brain persistence — #31 #32 #33 #35 #36 / 1.03 | Historical PG · [`OwnerApprovalCheckpointMissingArtifactAndAtomicUsage`](../test/integration/postgres.test.ts#L1918) ([ci-145-pg-hunt3.log:1323](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1323), [it-f12-after.log:52](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L52)), [`RestoreBeforeTombstoneStillDenies`](../test/integration/postgres.test.ts#L4978) ([ci-145-pg-hunt3.log:1903](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1903), [it-f12-after.log:101](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L101)) |
| P0 Tenant/Brain persistence — #31 #32 #33 #35 #36 / 1.04 | Historical PG · [`PreCommitAbortDuplicateEventAndCompetingWriters`](../test/integration/postgres.test.ts#L1291) ([ci-145-pg-hunt3.log:1218](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1218), [it-f12-after.log:46](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L46)) |
| P0 Tenant/Brain persistence — #31 #32 #33 #35 #36 / 1.05 | Historical PG · [`RestoreBeforeTombstoneStillDenies`](../test/integration/postgres.test.ts#L4978) ([ci-145-pg-hunt3.log:1903](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1903), [it-f12-after.log:101](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L101)), [`RetentionAndAclEpochProtectDerivedRows`](../test/integration/postgres.test.ts#L611) ([ci-145-pg-hunt3.log:267](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L267), [it-f12-after.log:34](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L34)), [`F-12 stale chunks are denied after document replacement`](../test/integration/postgres.test.ts#L5186) ([ci-145-pg-hunt3.log:1927](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1927), [it-f12-after.log:119](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L119)) · **OPEN** — downstream store propagation via V2-031–035 |
| P0 Tenant/Brain persistence — #31 #32 #33 #35 #36 / 1.06 | Historical PG · [`LostReplyRestartDuplicateCommandAndOrderedOutbox`](../test/integration/postgres.test.ts#L1972) ([ci-145-pg-hunt3.log:1329](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1329), [it-f12-after.log:58](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L58)) |
| P0 Tenant/Brain persistence — #31 #32 #33 #35 #36 / 2.01 | Historical PG · [`CrossTenantJoinExportBackgroundJobAndCompositeParents`](../test/integration/postgres.test.ts#L582) ([ci-145-pg-hunt3.log:261](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L261), [it-f12-after.log:28](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L28)) exercises DB isolation · [`CrossTenantDocumentPolicyDenialAndDirectRLS`](../test/integration/postgres.test.ts#L1218) runs in the isolated S4a database through production `BrainQueries` → `PolicyGate` → `PrincipalBroker` and direct SQL as the non-owner app role. [Offline receipt](evidence/g1-5/receipt.md) for `d1f7a5d` (PGlite PostgreSQL 17.5 + pgvector) · [RED](evidence/g1-5/before.tap) legacy Product B → GoGo read returned `[]` with zero deny receipts · [PASS](evidence/g1-5/after.tap) Product B → GoGo, Company admin → Personal, and GoGo → Product B each returned `PolicyDenied` and a matching `evidence.read` receipt. GoGo → Product B `evidence.export` recorded a deny and emitted zero documents. GoGo read matched its digest. Direct SQL without a scope predicate returned each principal's own row and digest. CI PASS on PR #176 `3a4b375`: run [46045500894](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46045500894), job `integration-postgres` 140663849393, `ok 6 - CrossTenantDocumentPolicyDenialAndDirectRLS`. **OPEN** — V2-035 copied-state evidence. |
| P0 Tenant/Brain persistence — #31 #32 #33 #35 #36 / 2.02 | Historical PG · [`RestoreBeforeTombstoneStillDenies`](../test/integration/postgres.test.ts#L4978) ([ci-145-pg-hunt3.log:1903](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1903), [it-f12-after.log:101](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L101)) uses a synthetic scoped GoGo copy · **OPEN** — V2-035 copied GoGo state and production-path query reconciliation |
| P0 Tenant/Brain persistence — #31 #32 #33 #35 #36 / 2.03 | Historical PG · [`RestoreBeforeTombstoneStillDenies`](../test/integration/postgres.test.ts#L4978) ([ci-145-pg-hunt3.log:1903](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/ci-145-pg-hunt3.log#L1903), [it-f12-after.log:101](/Users/maxnguyen/MyWorks/GoGo/dev/handoffs/agentic-v2/it-f12-after.log#L101)) discards the synthetic candidate and checks the original · **OPEN** — V2-035 rollback receipt reconciling the original GoGo state |
| P0 Tenant/Brain persistence — #31 #32 #33 #35 #36 / 2.04 | M · reviewed deployment migration/restore and handover of record, including V2-027.M |
| P0 Tenant/Brain persistence — #31 #32 #33 #35 #36 / 2.05 | H · independent-host recovery with signed targets, V2-025.H and drill #26 |

See [Temporal Goal lifecycle](temporal.md) for ordered admission, worker replay and joint restore.


### Goal recovery ownership

Migration `0015_goal_recovery.sql` adds a monotonic recovery generation to the Goal, a generation to the reasoning claim and a scoped unique recovery UUID on canonical notice rows. It retains previous outbox IDs, acknowledgements and unresolved effect attempts. A legacy running row without a claim generation requires readback. A replacement claim can release, checkpoint or start only under its own generation. A delayed hold cannot overwrite a disposed generation.

The Goal lock orders claim inspection, sealing and hold changes against the transaction that records `started_at`. Final start checks both PostgreSQL authority and the matching live Temporal Goal, lineage, phase and reasoning trigger and generation where applicable. The ordered incident receipt and the Owner notice acknowledgement have separate lifecycles. A launcher and control worker reporting the same incident reference the same event ID. Preserve the compatible workflow bundle and both stores when performing a joint restore.

### B1a delegation authority

The Owner signs the builder and issuer pins, target, limits and renewal rules. B1a issues one direct `builder-usage` grant. Verification issuance and consumption belong to B3. Verification continues through the existing Owner-signed entry.

Commission the optional `delegationIssuer` and `delegationAttestor` DSNs under separate custody. The signer login reads enrolled pins and prepares the claim context. The trusted commit adapter verifies the Ed25519 signature over the exact reservation or grant digest before submitting the transaction as `g5_delegation_attestor`. PostgreSQL checks the current pin again under lock. Possession of the attestor credential conveys proof-attestation authority, so keep it with the verification adapter. The public reserve entry accepts Run references. At composition, bind `pilotDelegationDecision` to the approved plan loader, live execution review and inspected checkout. The commit binds that decision to the same approval, plan digest, repository identity, ref and base revision.

A G3 booking converts a live hold to committed usage under the account and Goal locks. A new, receipt-linked CLI reservation debits one call in its ledger transaction. Settlement and replay consume no additional call. Renewal carries forward usage across generations. The envelope counts each participating account/Goal lineage once plus remaining live holds.

The consumer uses the selected scope, worker metering purpose and finance membership for business-row reads under forced RLS. Migration 0102 no longer consults `gogo_delegation.reader`. Its policies still apply to functions owned by `v2_owner` under that broker identity. A separate NOLOGIN function owner would also require coordinated membership changes to existing G5 and registry bootstrap rosters and their upgrade checks. The app receives EXECUTE on the consumer and retains its existing table privileges.

### B3 delegated verification (#246, migration 0108)

`DelegationEnvelopeV2` adds a third role to the Owner-signed envelope: an independent `verifier` with its own
principal, custody reference and `qa-verify` key pin, never the builder, the issuer or the Owner. Envelope v1 stays
builder-only and is enrolled exactly as before; the Owner signs v2 with `tools/g5-owner-sign.ts enroll-delegation-v2`
and revokes either version with the existing `revoke-delegation` verb.

- **Leaf.** `DelegationIssuer.issueVerification` grants the verifier one direct `verify` leaf on the task per live
  leased claim, reservation and epoch (`v2.issue_delegated_verification`, attestor login only, same lock order and
  replay rules as the builder leaf). The TTL is at most 30 minutes and never past the prep window, the claim/lease, the
  envelope or its horizon. A replay returns the committed receipt; a stale, killed or revoked binding returns it as
  `historical` and issues nothing new. A v1 envelope raises `delegation_verification_unavailable`.
- **Consumer.** The verifier signs `record-delegated-verification` claims with its pinned key.
  `ingestDelegatedVerification` (isolated `g5_check_ingest` login, worker execution binding) verifies the Ed25519
  signature; `v2.record_delegated_verification` requires the SPKI to equal the pin and the live predicate below: the
  leaf's claim is still the current one (request, lease, lease epoch), its attempt is verified stopped (lease released,
  `verified_stop_digest` set), and that attempt's `g5_publish` delivery was prepared at exactly the checked SHA for the
  leaf's execution Run. Before prepare, or for another SHA, nothing is recorded. `ingestPilotVerification` is
  unchanged and refuses delegated claims.
- **Publication** (Owner exception 2026-12-25). `v2.g5_publish_verified` keeps 0084's predicate verbatim and accepts,
  per receipt, either the Owner-signed check or `v2.g5_delegated_verification_live`, re-evaluated at every guard call:
  leaf unretired and unexpired, current envelope, kill epoch, generation and verifier membership, and the same
  claim/lease/epoch/prepared-SHA facts as at ingest. A new lease epoch, revoke or kill closes the guard for delegated
  receipts at once. Without the delegation opt-in (no B3 ingest grant) the delegated branch is false; EXECUTE on the
  helper stays with `v2_app` because PostgreSQL checks it for every guard call. The publisher and its writer call the
  guard unchanged.
- Grants follow the 0102 opt-in: the migration grants only where the attestor/issuer already hold the B1a entries, and
  `deploy/g5/bootstrap.sql` repeats them under `delegation_opt_in`.
