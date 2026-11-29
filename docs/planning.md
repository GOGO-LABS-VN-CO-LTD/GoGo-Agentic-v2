# V2-008 immutable executable plans

## Candidate boundary

`assembleCandidates` takes a verified `TenantContext`, trusted planning inputs, an untrusted structured planner reply and the G2 `ContextCollector`. The composition root supplies the Goal and version binding, exact config/grant/budget digests, runtime digest version, immutable repo and installation IDs, commit SHAs, approved paths, command sequences, verification receipts, action and tool pins, risk floors, and the actual served identity from reasoning. It supplies Owner questions already validated through G2 clarification, with their original wording and option order. Model output selects from these bindings and supplies the interpretation, dependencies, cited claims, risks and estimates. Strict schemas reject authority and approval fields throughout the reply.

Each task has a trusted verification command, receipt ID, and executable DoD. A required formatter or generator remains in its configured order even if the planner omits it. Each required acceptance assertion is linked to its source reference, task, check, responsible subject, and environment. A producer and all consumers have revisioned contract evidence for a compatible version, and each consumer has a dependency path to the producing task. Estimates use minutes and integer microdollars. Each alternative is validated as a complete PlanVersion. The primary version binds the alternative's full digest, estimate, and rejection reason. A material replacement has a new plan identity and binds the preceding plan ID, revision, and full digest.

The planner's citations must exactly match the exported and freshly collected G2 provenance. Brain evidence enters the candidate through ID, revision, digest, and the safe provenance manifest. For each verified fact, the canonical plan binds the citation and the server-verified UTF-8 byte range `[start, end)`. The quotation stays out of canonical copy. The copy gate also rejects complete source lines and eight-word passages, with case and spacing normalization. This is a deterministic verbatim check. Derived or paraphrased disclosures require independent critique before Owner presentation. Cross-product and Personal evidence use the existing G2 denial path. Company evidence requires its current purpose-scoped grant. An assumption needs a validation method. An unresolved material input blocks assembly even when it has a proposed validation method.

The result is frozen and includes the canonicalization v1 bytes and SHA-256 digest. Set-like inputs are ordered by stable identifiers. Commands, arguments and Owner question options retain their meaningful order. Generation returns candidates to the caller and has no database mutation. The trusted publisher must revalidate the selected candidate's citations before forwarding it to the existing control path. [V2-009](critique.md) gates publication on independent critique and verified closure for the candidate digest. V2-011 owns the Owner decision flow through the existing exact-digest, revision and epoch binding. V2-012 owns the integrated reject, replan and approval replay.

## Storage, operations and recovery

Apply `0016_candidate_bytes.sql` through the existing migration runner before enabling the candidate writer. The immutable version row stores the canonical string with the existing JSON body and full digest. The database checks that the bytes parse to the stored body and hash to the stored digest. `loadPlan` independently reproduces the canonical bytes. Every V2 PlanVersion requires planning metadata and canonical bytes. Publication, material replacement, and approval require fresh independent critique for the exact plan digest. The goal head and existing #43 approval, dispatch and reconciliation path continue to use the same PlanVersion identity. The existing publish command activates a plan pointer with admission closed.

- On a missing AC, missing producer, invalid DAG or unresolved input, correct the binding or obtain the missing evidence before generating a new candidate. P1, P2, P3 and P6 exercise these failures.
- On revocation or source movement between export and synthesis, the collector denies the operation or records `source_changed` and reinvestigation. Recollect from an authorized source and generate fresh bytes. Revalidation after revocation denies dereference while the original bytes and digest remain available for verification. P5 checks the safe denial receipt fields and the PostgreSQL case covers the grant epoch.
- On digest mismatch, hold admission and recover the matching immutable record through the existing restore procedure. Reconcile pending effects before reopening. On rollback, stop new candidate publication, fence or drain active work through the existing lifecycle, and retain migration 0016 and its bytes. A worker predating the planning metadata can resume compatible Goals after candidate-bound Goals drain or after restoring a compatible isolated snapshot and replaying denials. The named PostgreSQL suite covers canonical byte integrity and rejects publication without planning metadata.
- Material changes use the existing task fence and preserve historical approvals and findings. P9 and the existing PostgreSQL material replan case exercise those contracts. Owner decisions, review receipts and actual provider usage remain in their existing ledgers.

## Issue #9 core evidence

P1–P9 refer to [planning.test.ts](../test/reasoning/planning.test.ts). The database cases run in the existing named Blacksmith suite, with the E-07 minimum of 42 cases. Worktree results precede exact-head CI and review.

| Register suffix | Evidence or remaining work |
| --- | --- |
| Acceptance criteria / 1.01 | P1 validates cycles, missing and self dependencies, and duplicate IDs and edges. |
| Acceptance criteria / 1.02 | P2 verifies receipt-backed DoD and AC binding. P3 verifies compatible producer and consumer scope. |
| Acceptance criteria / 1.03 | P4 verifies stable canonical ordering and changed hashes for executable scope and alternative costs. |
| Acceptance criteria / 1.04 | P8 verifies exact-hash callback and dispatch binding. |
| Acceptance criteria / 2.01 | P1–P3 cover V1 DAG, repository, dependency and DoD/display vectors from `0072f72:test/goal-plan.test.js`. Scheduler runtime parity belongs to V2-020. |
| Acceptance criteria / 2.02 | P8 requires the current authenticated Owner approval. P6 rejects planner-authored approval. |
| Acceptance criteria / 2.03 | P5–P7 deny stale, forged, revoked, copied and out-of-scope context. |
| Acceptance criteria / 2.04 | P4 and P9 cover predecessor binding, affected-subgraph fencing and retained findings and approvals. Durable replay requires Blacksmith and integrated V2-012 receipts. |
| Universal Definition of Done / 1.01–1.04 | Local `npm run check` covers strict compilation, lint, unit and contract tests. Exact-head CI remains open. |
| Universal Definition of Done / 1.05 | Open pending Blacksmith PostgreSQL/Temporal integration and the G3 E2E replay. |
| Universal Definition of Done / 2.01 | Open pending the independent review and verified disposition of its P0/P1 findings. |
| Universal Definition of Done / 2.02 | P6 and P8 cover the adversarial Owner approval bypass. |
| Universal Definition of Done / 2.03 | P7 and P8 cover repo, path, command, tool, risk, arguments and authority bounds. |
| Universal Definition of Done / 3.01 | Candidate boundary above and P5–P8. Topic review remains open. |
| Universal Definition of Done / 3.02 | P5 records redacted denial receipts. The durable publish receipt awaits Blacksmith, and live telemetry awaits its operational lane. |
| Universal Definition of Done / 3.03 | Recovery procedures above and P1–P3, P5–P6 and P9. |
| Universal Definition of Done / 3.04 | Migration and rollback above. Named-suite migration and readback evidence awaits Blacksmith. |
| Universal Definition of Done / 4.01 | Open pending independent Sol review on the integrated group head. |
| Universal Definition of Done / 4.02 | Open pending exact-head Blacksmith and other required CI receipts. |
| Universal Definition of Done / 4.03 | Open pending group feature-branch PR to develop. |
| Universal Definition of Done / 4.04 | Local change confined to `feature/GOGO-9-v2-planning`. Group PR provenance is pending. |

The worktree test replies are deterministic fixtures. Real planner, challenger and judge calls require a separate Owner window. Live four-discipline critique, benchmark, sealed qualification custody, durable decision replay and both base-movement cases remain at the integrated G3 gate.
