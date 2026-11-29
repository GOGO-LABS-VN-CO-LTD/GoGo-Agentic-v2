# V2-007 context collection and provenance

The trusted worker registers evidence against a Goal, product scope, adapter, immutable repository ID and authorized installation where applicable, locator and source revision. Each registration binds an existing evidence reference and separate read and export authority. Product B has its own registrations. A repository transfer needs an updated installation binding and the same immutable repository ID. CI evidence requires the exact PR head and base, run ID and attempt. The adapter stamps a stable observation time and expiry and must honor its abort signal.

Collection rechecks the principal, denial gate, purpose, grant, current provenance and SHA-256 at selection, assembly, export and citation display. The PostgreSQL adapter uses G1 artifact and document RLS for every contributor and reads the current source digest through the authorized document. It fingerprints the contributing source and document ACL revisions as the Brain ACL revision. The cache is bounded to 64 items and keyed by the authenticated principal, session, ownership and product scope, Brain, grant, purpose, corpus revision and pinned provenance. A cache hit still observes authority and provenance before and after use. The product path denies Personal content. Company evidence needs an explicit live read or export grant for the registered resource and the associated ACLs.

Reasoning materializes only snapshot files present in the registered evidence at the approved repository ID, commit, path and digest. The #43 start transaction checks the exact export manifest while holding its existing approval, lease and denial fences. The Docker invocation uses the existing dispatch deadline. Collectors serving direct exports and citation displays pass the sink an AbortSignal tied to the transaction and a four-second readout deadline. Sinks must check the signal after any await and before emitting.

For each verified fact, the model supplies the citation and copies the same verbatim passage into `statement` and `quote`. The server searches the authorized bytes of that revision and stores the first exact match as a UTF-8 byte range with an exclusive end. A missing match or a different statement rejects the entire reply. Assumptions and material unknowns carry validation methods. Proposals and critiques keep their summary advisory. Missing AC and conflicting producer or consumer versions produce a material-unknown wait. Supply an issue-sized acceptance register artifact and exact producer and consumer version artifacts through the same registered reader. The graph receives approved evidence and an authorized preceding result. Workflow history carries the existing reference and wait envelope.

The registered decision index lists decision IDs found in the authorized revision. Before issuing a question, the Activity searches the registered decision sources under the current principal and binds the clarification to the Goal owner, checkpoint, epoch and decision search. A prior decision blocks a repeated question. A valid question and its options retain their original strings. Unsafe model text uses the registered safe wording for the same material decision. Decision source authorization and provenance are checked again before citation display and checkpoint publication.

## Recovery, audit and rollback

| Condition | Action and fixture |
| --- | --- |
| Policy or GitHub unavailable | Try at most twice within the caller and readout deadlines, record the failure code and route to recovery. The fault and clarification unit fixtures exercise this path. |
| Source changes, stale PR or CI | Discard the read, retry source movement once and request reinvestigation using the trusted bindings. The source movement and CI fixtures cover revision and attempt changes. |
| Missing, corrupt or revoked evidence | Abstain and re-collect before proposing a result. The hash, citation, Company revocation and Personal denial fixtures exercise these cases. |
| Invalid or unbound question | Regenerate from the registered decision template where available. Otherwise the Activity waits without publishing a question. The V1 and bound-clarification fixtures cover both paths. |

The checkpoint keeps a safe manifest of evidence refs, provenance digests, kinds and timestamps. The denial callback emits a request digest, stage, fixed code, attempt count and disposition. Bind this callback to the deployment's controlled trace sink. Source bodies, locators and raw exceptions do not belong in these records. The unit and PostgreSQL fixtures use synthetic canaries to exercise the projection.

Apply migrations through `0039_company_goal_evidence.sql` before enabling Goal artifact collection. The command host must supply a trusted `GoalArtifactIntake` to `Commands` at startup. Creation commits the event and records the digest of a nonempty intake manifest in the same transaction. Both direct wake and relay delivery wait until successful provisioning clears that digest. Retry the original create command with the same principal and immutable artifact set. A completed retry returns the existing event. Intake can also link an existing Company artifact using the creator's live sharing grant and the specified read purpose.

The production reasoning root requires `GoalArtifactAccess.recovery` at startup. Configure it with the trusted historical source adapter and a provisioning pool. A missing binding can be recovered from the active approved plan when live ACLs allow the existing artifact, its decrypted digest matches the reference and its provenance matches the plan manifest. Recovery locks the Goal head and rechecks the current plan digest and approval in the binding transaction. Company bindings require the caller's current sharing grant on every read.

For rollback, close admission and drain or fence active turns. Retain the database, forward ledger and receipts. A 0038 binary refuses a 0039 ledger with `unknown_migration_history`. Restore service with a known-good or forward-fixed binary that recognizes the exact 0039 checksum and honors pending intake. Run its migration to completion, including constraint validation. Reconcile pending creates by exact retry and verify an approved legacy Goal can read its evidence under live policy. Reopen admission once both adapters pass startup, pending intakes and fenced turns are reconciled, and the deployment and recovery gates permit admission. Migration 0011 reseals legacy checkpoints using the product key and preserves their evidence and decision-search bindings. Citation display re-collects provenance before opening a sealed output. The existing V2 reasoning budget and effect reconciliation procedures apply.

V2-007 supplies the adapter contract, PostgreSQL reader and registered fixtures. V2-019, V2-032, V2-033 and V2-036 own the live GitHub, ingestion, retrieval and tool registration integrations. Product B tests exercise synthetic authorized bindings. The model-backed record run retains the authorization requirement in [the reasoning runbook](reasoning.md).

## Issue #8 AC evidence

IDs below are the suffixes of the corresponding `#8` rows in the AC register.

| Assertion | Evidence or remaining gate |
| --- | --- |
| Acceptance criteria / 1.01 | `facts resolve to exact bytes and assumptions carry a validation method` and `missing AC and conflicting producer/consumer versions block material context`. |
| Acceptance criteria / 1.02 | `decision search precedes a bound clarification`, `the reasoning clarification entry point searches as the current principal`, and the existing epoch-bound wait/replan case. Live Owner delivery belongs to V2-011. |
| Acceptance criteria / 2.01 | `V1 #12 authorized file survives repo transfer`, stale CI, unavailable context, and safe wording/option vectors. The shared Owner prompt vectors cover the V1 planner and OwnerPromptStore boundaries at `ecef0c0`, including semicolons and outbound redaction. |
| Acceptance criteria / 2.02 | G1 contract tests for stale, revoked and fabricated Owner approval. The #43 reasoning composition still uses the existing Effects admission and durable start. |
| Acceptance criteria / 2.03 | Wrong repository, stale CI, source movement, hash mismatch, invented reference, unbound question and cache-denial tests. The PostgreSQL cases add live ACL and revocation evidence in CI. |
| Acceptance criteria / 2.04 | `approved workflow waits are epoch-bound and replan fences reasoning` and checkpoint scope/epoch fixtures. The cited result's manifest is retained in the checkpoint. |
| Universal Definition of Done / 1.01–1.04 | `npm run check`. |
| Universal Definition of Done / 1.05 | Open pending Blacksmith PostgreSQL/Temporal/launcher evidence for the changed head and the separately authorized real reasoning node. |
| Universal Definition of Done / 2.01 | Open pending independent review and verification of any P0/P1 dispositions on the changed head. |
| Universal Definition of Done / 2.02 | `malformed output, revoked/forged citations, and model-authored approval reject`, plus the existing G1 adversarial admission suite. |
| Universal Definition of Done / 2.03 | Snapshot binding, Product B/cache isolation and wrong repository fixtures, plus the existing G1 approval-bound scope tests. |
| Universal Definition of Done / 3.01 | Security boundary above and negative provenance/ACL fixtures. PostgreSQL results remain pending CI. |
| Universal Definition of Done / 3.02 | `safe provenance manifest exposes only refs, fingerprints, kinds and times` and `policy and GitHub faults retry within budget and produce recovery receipts`. Live tracing sink verification remains open. |
| Universal Definition of Done / 3.03 | Recovery table and local fault/retry vectors. |
| Universal Definition of Done / 3.04 | Migration and rollback procedure above. |
| Universal Definition of Done / 4.01 | Open pending independent Sol review on the integrated group head. |
| Universal Definition of Done / 4.02 | Open pending green exact-head CI. |
| Universal Definition of Done / 4.03 | Open pending the feature-branch PR to develop. |
| Universal Definition of Done / 4.04 | Worktree verified on the G2 feature branch. No commits or pushes were made. |
