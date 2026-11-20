# V2-009 independent plan critique

`PlanCritic` takes the V2-008 canonical candidate, trusted requirements and risk policy, and registered G2 evidence. BA checks requirements, acceptance assertions and assumptions. Architecture checks boundaries, contracts and dependencies. QA checks evidence, observable tests and rollback. Security checks access, disclosure and trust boundaries. An Owner-selected compact policy allows one complete review of a low-risk plan. The default uses four reviews. Medium-risk reviews add uncertain contracts and dependencies. High, critical, cross-repository, Infra and security-sensitive work receives specialist review.

All slots use the candidate's pinned Claude Fable route and pinned review skill. The #43 adapter binds the exact request to a fresh read-only challenger turn, checks the evidence references in its launch arguments and accepts only confirmed readback for that invocation. Only the observed served family counts. Multiple Fable sessions supply four discipline verdicts and one independent family. The collector checks the current export before dispatch and again before recording a verdict. The readback schema accepts categorical objections, severity, exact evidence references and affected task IDs. The immutable ledger records receipt and session identity, citations and fingerprints, with model prose and Brain bodies excluded.

Apply `0022_critique_authority.sql` and `0024_critique_attest.sql` using the migration runner. Provide the critique service a dedicated attest broker: a `ConnectionBroker` with `assumeAppRole` on a pool able to assume `v2_app` and `v2_provision`, kept outside command ingress. Authorization, the Goal lock and the attested write share that one transaction: after the checks the ledger switches to `v2_provision` and calls `v2.attest_plan_critique`, a `SECURITY DEFINER` function owned by `v2_owner` that rechecks scope binding, entry key, Owner identity and the control grant, then inserts the draft and entry together. `v2_provision` has no direct table access to critique rows (G3P-R01), so an attested row can never commit without its authorization. 0024 has no down migration: stop pre-0024 critique workers before applying it, because their direct inserts now fail closed with `42501`; roll back by restoring the previous compatible snapshot as described in `docs/persistence.md`. Prior rows without an attestation stay in the audit history and require fresh review for admission. The reasoning composition provisions an immutable read-only envelope and request for a Goal turn, resolves the exact candidate and current review authority, and reads author identity through confirmed invocation evidence. A Codex CLI request attestation can be kept as advisory evidence. It leaves independent review queued with an Owner notice. The worker submits a verdict via the G3 reservation, #43 start fence, confirmed effect receipt and encrypted readback.

Commands and privileged dispatch resolve current planning requirements, outstanding Owner questions and scoped evidence through the plan review authority. Publication and replacement bind the latest reviewed draft, and Owner review reads unpublished predecessor bytes from that lineage. The review gate reopens the sources for the manifest and current closure proofs even within the original freshness window.

## Finding and admission rules

Commands require complete independent critique for the exact digest at publication, material replacement, Owner approval and admission of canonical candidates. Publication also checks current config, grant and budget digests. Candidate evidence expiry holds the gate. Legacy approval and read-only reasoning envelopes retain their existing contracts. A canonical replacement carries the predecessor binding and receives new verdicts. The ledger follows that binding to retain dissent, including a reviewed draft superseded before publication. The publisher supplies the next Goal revision after the applicable planning or handoff event.

P0 and P1 block until the authenticated objector verifies a correction or the authenticated Goal Owner records an explicit, grant-checked disposition backed by passing evidence. Ordinary approval is a separate command. Verification binds the exact finding, actor, target candidate digest and authorized evidence. P2 remediation records the Owner choice. A debt decision stays pending across replay and successor candidates until a confirmed receipt is recorded for that decision. P3 remains available for reporting.

## Operations and rollback

- Apply migration 0017 with the existing runner before enabling canonical publication. The command-scoped ledger uses forced RLS and append-only application privileges. The database prevents reuse of a verdict session or invocation within a product.
- On unavailable pinned capacity, retain the deferred turn and send the retry and notice through the G2 queue adapter. It uses a stable turn and reason for idempotency. A restarted reviewer replays pending delivery and skips committed verdicts. An unconfirmed #43 attempt waits for readback or reconciliation.
- Reject malformed replies, unauthorized refs and mismatched receipts. On expired or changed evidence, recollect from the registered sources and issue a freshly bound candidate. Keep the prior review and record any verified disposition on the successor.
- For rollback, stop new candidate publication and reconcile in-flight read-only turns. Retain the ledger and schema. Keep candidate admission closed on workers that predate the gate. Resume canonical publication when compatible workers and the approved route are restored.

## Issue #10 evidence

| Assertion | Worktree evidence |
| --- | --- |
| Acceptance / 1.01 | C1, C2, C5, C6 and C8 cover all disciplines, served-family independence, outage, stale digest and confirmed readback. The named PostgreSQL suite contains the publication gate case. |
| Acceptance / 1.02 | C4, C6 and C7 cover conflicting findings, bound verification, explicit Owner disposition and unresolved debt. |
| Acceptance / 2.01–2.03 | P1–P8, G1 admission contracts and C2–C4 cover V1 inputs, current Owner authority, and malformed, stale or unauthorized context. |
| Acceptance / 2.04 | P9 and C6 cover affected-task fencing and successor history locally. Integrated V2-012 replay remains open. |
| DoD / 1.01–1.04 | Local compilation, lint, unit and contract checks use `npm run check`. Exact-head CI remains open. |
| DoD / 1.05, 2.01–2.03 | Local closure and admission negatives are covered. Named PostgreSQL, integrated G3 admission and independent head review remain open. |
| DoD / 3.01–3.04 | Security, recovery and rollback are documented here. C3, C5 and C8 cover safe denial, retry and readback signals. Live operational and migration receipts remain open. |
| DoD / 4.01–4.04 | Worktree changes are on the G3 feature branch. Independent review, CI and PR provenance remain open. |

C1–C8 are deterministic cases in [planning.test.ts](../test/reasoning/planning.test.ts). The named PostgreSQL suite retains the E-07 minimum of 42 passing cases and adds critique publication, replay and RLS coverage. Production composition of the prepared critique turn, live queue delivery and served-model proof require the authorized G3 call window.
