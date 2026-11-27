# G1 #5 AC 2.01 · Cross-tenant document policy receipt

- Candidate SHA `d1f7a5da1fe975451f13849c11303eb1de6a7834`. Base SHA `da76b10c056d195e9b62134af4975ee3811bb496`.
- Offline replay used Node 22.22.2 and PGlite PostgreSQL 17.5 with pgvector. The probe ran the candidate's `crossTenantDocumentCase` against a serial, role-aware PGlite adapter with the integration bootstrap, seed and restore fixtures.
- FAIL-before, exit 1. The probe substitutes the legacy fixture broker only for the cross-tenant document reads. Product B → GoGo returned `[]` with zero deny receipts. [TAP RED](before.tap)
- PASS-after, exit 0. The production broker returned `PolicyDenied` for all three cross-tenant reads and each receipt matched its `decisionId`. The denied export emitted zero documents. GoGo read matched its digest, and direct SQL under the non-owner role returned only the caller's scoped row and digest. [TAP GREEN](after.tap)

## GitHub Actions

**BLOCKED**. On 2026-11-28, GitHub returned HTTP 422 for both the candidate `d1f7a5d` and the receipt commit `153bc7e`. The PR workflow run query returned zero runs for each SHA. Run ID, job ID and TAP PASS for `CrossTenantDocumentPolicyDenialAndDirectRLS` from `integration-postgres` remain pending.
