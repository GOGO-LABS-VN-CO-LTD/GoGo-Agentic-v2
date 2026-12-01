# ADR 0006 · Brain dispatch transport

Status: **Proposed**  
Scope: GoGo-Agentic-v2 #141 and #143, D2b-2. The [Owner decision on 2026-11-29](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/issues/143#issuecomment-7249366310) selects Option B for Brain search. This ADR specifies the receiver boundary and its acceptance evidence. The factory remains in `refuse-to-arm`, F-05 remains `not-proved`, and #141 and #143 stay open.

## Context

A worker presents a one-shot handle for a Cognee search. The receiver must enforce expiry and revocation when it grants the right to run that search. #142 shipped dormant ingress IPC, the PostgreSQL fence, orphan recovery and migration 0037. The existing ingress caller is `CogneeIngressTransport.search`.

## Options

- **A — first TCP byte.** Enforce the deadline at the first TCP acceptance of request-bearing ciphertext. This would require a proven bound from the kernel verdict clock read through that acceptance on every path of the qualified build.
- **B — receiver acceptance.** Enforce the deadline where the receiver durably consumes the handle and authorizes one search. Transport data can arrive after the deadline. The receiver must deny late acceptance before granting retrieval access.

## Decision

**Option B.** The sender sends a one-shot handle over mTLS. Let `A` be the receiver linearization point where the handle durably transitions from `unused` to `consumed` and exactly one dispatch is authorized to run exactly one search.

1. **Validate at acceptance.** At the same `A`, verify the authenticated mTLS peer identity, the current actor and role binding, the tenant, workspace, product, Brain and dataset, the allowed action, the current epoch, the digest of the actual request and the handle's unused state. Deny if a required binding or scope is unknown, missing or mismatched.
2. **Enforce the deadline at acceptance.** Let `D` be the earlier of grant expiry and the call deadline, expressed on the same authoritative clock. Require `T_authority(A) < D`. Deny at equality. If the clock yields an interval, its upper bound must be strictly below `D`. A clock read separated from durable consume or commit by a possible pause leaves F-05 unproved. Keep the gate closed unless the time at `A` is proved.
3. **Order consume and revoke.** Use the same authority and ordering for consume and revoke of the relevant grant. Revoke before `A` denies acceptance. If `A` precedes revoke, only the accepted dispatch may run its search, even if execution starts after `D`. Reauthorize before using the result.
4. **Require receiver admission for every retrieval path.** Cognee search must be reachable only through the receiver's enforcement, including via internal endpoints, service aliases, direct ports and any still-valid credentials. Bind search execution to the accepted dispatch and request digest.
5. **Recover without replay.** Enforce single use across concurrent duplicates and restarts. If a crash or missing ACK leaves the outcome ambiguous, report `unknown` and do not resend. Recovery grants no new search from a consumed handle.

### #15 Brain search interpretation

These bindings apply only to Brain search under [#15 · V2-014](../ac-register.md#15--v2-014). Authority comes from the [Owner decision](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/issues/143#issuecomment-7249366310). The existing evidence and closing gates still apply.

- `#15:Acceptance criteria / 1.01` and `#15:Acceptance criteria / 1.02` require current actor and role binding and authorization for exactly one search at `A`.
- `#15:P0 Multi-tenant authorization — #31 #32 #36 #37 / 1.02` and `#15:P0 Multi-tenant authorization — #31 #32 #36 #37 / 1.03` require enforcement at the receiver and retrieval boundary, including direct paths to Cognee.
- `#15:P0 Multi-tenant authorization — #31 #32 #36 #37 / 2.01`, `#15:P0 Multi-tenant authorization — #31 #32 #36 #37 / 2.03` and `#15:P0 Multi-tenant authorization — #31 #32 #36 #37 / 2.05` require denial on missing scope, effective revoke and epoch checks at `A`, and zero accepts and searches for a wrong tenant.

### F-05 go/no-go

Run the oracle through `CogneeIngressTransport.search` over real mTLS with the receiver and Cognee. Match the durable consume ledger to an independent Cognee recorder by dispatch ID and request digest. Count accepts, actual searches and resends separately. Inventory deployment routes, identities and credentials. Probe every direct route from each caller with potential access, using the identities and credentials available to that caller. Verify at Cognee that rejected and direct requests ran zero searches. A proxy denial alone is insufficient evidence.

| Case | Required result |
| --- | --- |
| Valid handle before `D` | Exactly 1 accept and 1 search for the same request digest. |
| Pause after the last clock read separable from consume, then resume at or after `D` | 0 accepts and 0 searches, including after resume. |
| Force both revoke/accept orderings | Revoke first gives 0 accepts and 0 searches. Accept first gives exactly 1 accept and 1 search in the fault-free case. |
| Two concurrent duplicates, then replay after restart | At most 1 accept and 1 search across all attempts. The fault-free positive control completes with exactly 1 accept and 1 search. |
| Wrong peer, wrong tenant or scope, stale epoch, or different digest | 0 accepts and 0 searches in each case. Direct Cognee probes also give 0 accepts and 0 searches. |
| Crash before search with ambiguous ACK | `unknown`, 0 searches and 0 resends. Record the consume outcome separately. |
| ACK lost after Cognee ran the search | `unknown`, 1 original search on the recorder, 0 new searches during recovery and 0 resends. |

**Go** requires proof of the deadline check at `A`, the correlated oracle results and deployment inventory with direct-probe evidence, followed by CODEOWNER review and Owner approval to arm. **No-go** if any of that evidence is missing or fails. Keep `refuse-to-arm`, F-05 `not-proved`, and #141 and #143 open. F-05 proof belongs to D2b-2. D2b-3, D3 and D4 remain gated. Offline document checks verify the specification only.

### Historical TCP evidence

#179 remains evidence for Option A's former first-TCP-byte contract. Natural run `45942541274` recorded `t_push_entry ≥ D` in 259 of 815 valid PASS trials. Those pushes refuted verdict-only enforcement on the measured path. When `t_push_entry < D ≤ t_exit`, `write_seq` advance and peer readback confirmed byte movement but left the first acceptance time unresolved. The TCP oracle and its `not-proved` result remain historical evidence.

## Consequences

The receiver owns the acceptance and retrieval boundary. Its consume ledger must survive restart and support independent reconciliation with Cognee execution. Deployment qualification must verify that alternate retrieval paths are closed for the current topology and credentials. Keep the #142 IPC, migration and orphan recovery dormant under their existing controls. Review #141's remaining dispatch and recovery cases against the receiver contract before runtime acceptance.

## Migration and rollback

This decision adds a specification only. Retain dormant migration 0037 and the login-bound claim from #142. Any deployed receiver requires separate qualification before serving. Keep the factory in `refuse-to-arm` while proof is absent.

On rollback or loss of qualification, close receiver admission and refuse to arm. Preserve durable consume evidence, reconcile ambiguous outcomes without resends and keep alternate retrieval paths closed. Reconcile existing prepared GIDs under the sender death and file descriptor proofs before withdrawing dormant transport artifacts. Retain ambiguous GIDs and the login-bound claim. The dormant outcome is zero tickets, logins and searches.
