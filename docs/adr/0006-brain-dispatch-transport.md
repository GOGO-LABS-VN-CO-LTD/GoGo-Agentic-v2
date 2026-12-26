# ADR 0006 · Brain dispatch transport

Status: **Proposed**  
Scope: GoGo-Agentic-v2 #141 and #143, D2b-2. The [Owner decision on 2026-11-29](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/issues/143#issuecomment-7249366310) selects Option B for Brain search. This ADR specifies the receiver boundary and its acceptance evidence. The factory remains in `refuse-to-arm`, F-05 remains `not-proved`, and #141 and #143 stay open.

## Context

A worker presents a one-shot handle for a Cognee search. The receiver must enforce expiry and revocation when it grants the right to run that search. #142 shipped dormant ingress IPC, the PostgreSQL fence, orphan recovery and migration 0037. The existing ingress caller is `CogneeIngressTransport.search`.

## Original options (November 2026)

- **A — first TCP byte.** Enforce the deadline at the first TCP acceptance of request-bearing ciphertext. This would require a proven bound from the kernel verdict clock read through that acceptance on every path of the qualified build.
- **B — receiver acceptance.** Enforce the deadline where the receiver durably consumes the handle and authorizes one search. Transport data can arrive after the deadline. The receiver must deny late acceptance before granting retrieval access.

## Decision

**Option B.** Production amendment, Owner decision of 2026-12-25 (decisions-log, entry “F-05 production”). The November text combined durable handle consumption with permission to search and allowed a search accepted before expiry to start later. Option (a) separates those events. Let `D = min(grant expiry, call deadline)` in authority time. A clock interval passes a strict deadline only when its upper endpoint is earlier. Loss of clock continuity, including across suspend, invalidates the bound.

1. **R — reservation.** The receiver durably burns the handle for one dispatch. Enforce separate uniqueness of handle/issuance and dispatch ID in PostgreSQL across replicas and restarts. Only the live winner can mint once and forward once. A committed R by itself grants no retrieval. After commit, check authority time before minting. Late or uncertain winners abandon the reservation.
2. **A — admission.** Inside Cognee, the backend gate spends a receiver-issued single-use token for the actual request. Bind issuer, audience (pinned Cognee deployment), expiry at or before D, dispatch ID, exact request digest, authenticated presenting peer and full authorization scope. Under the same PostgreSQL serialization as revoke, re-read the claim, actor/role, tenant/workspace/product/Brain/dataset, action, epoch, incarnation and gate. Compare the actual peer and bytes, enforce a single winner and require `T_authority(A) < D` and strictly before token expiry. Revoke ordered before A denies even after R. Revoke after A can invalidate use. For a concrete commit witness, sample the continuous authority clock after durable spend acknowledgment. A qualifying upper bound proves that the ordered spend committed in time. A late or missing witness leaves the token burned and permits no E. Only the live winner may proceed. A receipt or a lost ACK can never authorize another attempt.
3. **E — execution.** E is the start of the first protected backend retrieval for the admitted search. Identify it separately for CHUNKS and CHUNKS_LEXICAL. Every reachable protected path must enforce the gate or be closed. Make the final reject-capable time check (C) adjacent to E, after avoidable waits. Pause after C can still move E across D. No hard upper bound on this interval is assumed.
4. **Use.** Buffer privately. Release only with authenticated, correlated backend evidence whose authority-time upper bound proves E < D, and fresh authorization for the exact result at use. Deny equality. Discard on late or unprovable E, expiry at use, revoke, binding change or ambiguous outcome. Cover context, caches, streaming, audit payloads and downstream model input. Emit only outcome metadata on discard. This bounds disclosure and preserves single use and ordered admission. It does not guarantee zero late backend work, cancellation of a running read at D, or erasure of backend side effects.

After durable R and a timely mint-window check, the receiver challenges the live ingress on its separate mTLS control channel. The hello binds the authenticated ingress peer, dispatch and claim. The single-use answer binds the dispatch, reservation and fresh challenge nonce. Acceptance of the matching answer is the liveness ordering point. A cancellation observed before mint, EOF, or a missing or ambiguous answer abandons R without mint or forward. The receiver checks liveness again before forwarding. Once bytes may have been forwarded, a disconnect or lost reply leaves the outcome unknown. Discard the result, reconcile the durable records and never resend.

In case 7, positive proof that the credential for this call's binding was revoked yields `denied` and `evidence_denied`. If revoke proof is unavailable, take the recovery/outage path (`context_recovery_required`) and withhold use.

### #15 Brain search interpretation

These bindings apply only to Brain search under [#15 · V2-014](../ac-register.md#15--v2-014). Authority comes from the [Owner decision](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/issues/143#issuecomment-7249366310). The existing evidence and closing gates still apply.

- `#15:Acceptance criteria / 1.01` and `#15:Acceptance criteria / 1.02` require current actor and role binding and authorization for exactly one search at `A`.
- `#15:P0 Multi-tenant authorization — #31 #32 #36 #37 / 1.02` and `#15:P0 Multi-tenant authorization — #31 #32 #36 #37 / 1.03` require enforcement at the receiver and retrieval boundary, including direct paths to Cognee.
- `#15:P0 Multi-tenant authorization — #31 #32 #36 #37 / 2.01`, `#15:P0 Multi-tenant authorization — #31 #32 #36 #37 / 2.03` and `#15:P0 Multi-tenant authorization — #31 #32 #36 #37 / 2.05` require denial on missing scope, effective revoke and epoch checks at `A`, and zero accepts and searches for a wrong tenant.

### F-05 go/no-go

Run the same oracle on CI `integration-cognee` and the mini through `CogneeIngressTransport.search`, with real mTLS, PostgreSQL and the pinned derivative Cognee image. Reconcile durable R and A, independently observed E, sender resends and actual result use (U) per dispatch and digest. Include uncorrelated backend events in the run totals. Use barriers and real authority time. Exercise both search modes and each limiting source of D.

| Case | Required observations (zero resends throughout) |
| --- | --- |
| Authorized control | R/A/E/U = 1/1/1/1, matching digest, seeded result, upper(A) < exp ≤ D and upper(E) < D. |
| Delay R commit or pause R→A until D or later | R may burn. A/E/U = 0/0/0. Include equality at token expiry earlier than D. |
| Pause after last separable A clock check before durable token spend | No qualified A, E or use if the spend cannot be proved timely. Count a burned token separately. |
| Pause after A before C, resume at/after D | 1/1/0/0. |
| Pause after successful C before E, including equality | 1/1/0/0 if backend denies. If E occurs late, 1/1/1/0 with a recorded discard. Demonstrate the discard branch with a real late E whenever C and E are separable. |
| Force both revoke orders and revoke between response and use | Revoke first gives A/E/U = 0/0/0. A first allows one timely search in the fault-free control. Revoke before use gives U = 0. |
| Concurrent duplicates on two replicas, restart and replay | At most one R, A and E in total, including same handle with different dispatch IDs and same dispatch with different handles. Exercise token replay independently of receiver replay. |
| Invalid token, wrong peer, actor/role, scope, epoch, digest or missing binding | A/E/U = 0/0/0 for each. Probe each reachable route/alias/port/backend from each capable caller with its available credentials. Direct probes produce zero backend reads, including untagged reads. |
| Crash before E, or lose ACK after E | Ambiguous caller gets unknown. Reconcile R/A at each crash point. E = 0 before execution or exactly one original E after execution. Recovery adds zero searches and U = 0. |
| Missing/mismatched E receipt, uncertain clock, restart or sleep/resume | U = 0 whenever timeliness or authority is uncertain. Fail qualification on unobservable backend events or recorder gaps. Verify clock continuity and direct-path closure separately on the mini. |

Record three distinct qualification results:

- **Late E and discard.** Park after C and before the first protected read until after D. Observe the real read, late receipt and U = 0.
- **Clock continuity (F-02, disposition d).** B1 samples PostgreSQL wall time without a continuity witness. A backward step can make the post-spend A witness appear earlier than token expiry and D after a late spend. At E it can make the post-read sample appear earlier than D after a late read, permitting release. The clock implementation is deferred to B3. Before arming, the exact deployment must demonstrate a continuous authority-time bound across the relevant samples and fail closed on loss of continuity, including suspend, restart or clock adjustment.
- **Exact equality.** Independently exercise upper(A) = token expiry, upper(A) = D and upper(E) = D. Strict comparison must refuse admission or discard at use, respectively.

Dormant B1 may merge under this ADR without a new Owner decision. Arming is prohibited while continuity evidence is missing.

**Go** requires both environment receipts at the candidate revision, pinned images, per-mode entry mappings, clock bounds, route/credential inventory, complete counts and CODEOWNER/Astra review. B3 repeats qualification on the exact deployment and requires separate Owner approval to arm. **No-go** on missing evidence, unordered revoke, duplicate execution, late admission or any result used without both checks. Keep the factory in `refuse-to-arm`, F-05 `not-proved` and #141/#143 open until qualification. D2b-3, D3 and D4 remain gated.

### Historical TCP evidence

#179 remains evidence for Option A's former first-TCP-byte contract. Natural run `45942541274` recorded `t_push_entry ≥ D` in 259 of 815 valid PASS trials. Those pushes refuted verdict-only enforcement on the measured path. When `t_push_entry < D ≤ t_exit`, `write_seq` advance and peer readback confirmed byte movement but left the first acceptance time unresolved. The TCP oracle and its `not-proved` result remain historical evidence.

## Consequences

The receiver owns reservation. Cognee owns admission. Their durable records must survive restart and reconcile with independently observed backend execution and result use. Deployment qualification must verify that alternate retrieval paths are closed for the current topology and credentials. Keep the #142 IPC, migration and orphan recovery dormant under their existing controls. Review #141's remaining dispatch and recovery cases against the receiver contract before runtime acceptance.

## Migration and rollback

Implement the reservation and token-spend ledger additively in migration 0111. Retain dormant migration 0037 and the login-bound claim from #142. Any deployed receiver requires separate qualification before serving. Keep the factory in `refuse-to-arm` while proof is absent.

On rollback or loss of qualification, close receiver admission and refuse to arm. Preserve durable consume evidence, reconcile ambiguous outcomes without resends and keep alternate retrieval paths closed. Reconcile existing prepared GIDs under the sender death and file descriptor proofs before withdrawing dormant transport artifacts. Retain ambiguous GIDs and the login-bound claim. The dormant outcome is zero tickets, logins and searches.
