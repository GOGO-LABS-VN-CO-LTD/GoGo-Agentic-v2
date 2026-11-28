# G1 #5 AC 2.01 · Cross-tenant document policy receipt

- Candidate SHA `d1f7a5da1fe975451f13849c11303eb1de6a7834`. Base SHA `da76b10c056d195e9b62134af4975ee3811bb496`.
- Offline replay used Node 22.22.2 and PGlite PostgreSQL 17.5 with pgvector. The probe ran the candidate's `crossTenantDocumentCase` against a serial, role-aware PGlite adapter with the integration bootstrap, seed and restore fixtures.
- FAIL-before, exit 1. The probe substitutes the legacy fixture broker only for the cross-tenant document reads. Product B → GoGo returned `[]` with zero deny receipts. [TAP RED](before.tap)
- PASS-after, exit 0. The production broker returned `PolicyDenied` for all three cross-tenant reads and each receipt matched its `decisionId`. The denied export emitted zero documents. GoGo read matched its digest, and direct SQL under the non-owner role returned only the caller's scoped row and digest. [TAP GREEN](after.tap)

## GitHub Actions

**PASS** on PR #176 head `3a4b375c245b7330560f616478059d56caa2c9c5` (the SA-fix commit; same code as candidate `d1f7a5d` plus this receipt): CI run [46045500894](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46045500894), job `integration-postgres` 140663849393 `success`, TAP line 832 `ok 6 - CrossTenantDocumentPolicyDenialAndDirectRLS`. The earlier 422 came from querying before the branch was pushed (the night pipeline pushes once after review).
