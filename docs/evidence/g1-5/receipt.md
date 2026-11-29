# G1 #5 AC 2.01 · Cross-tenant document policy receipt

- Candidate SHA `d1f7a5da1fe975451f13849c11303eb1de6a7834`. Base SHA `da76b10c056d195e9b62134af4975ee3811bb496`.
- Offline replay used Node 22.22.2 and PGlite PostgreSQL 17.5 with pgvector. The probe ran the candidate's `crossTenantDocumentCase` against a serial, role-aware PGlite adapter with the integration bootstrap, seed and restore fixtures.
- FAIL-before, exit 1. The probe substitutes the legacy fixture broker only for the cross-tenant document reads. Product B → GoGo returned `[]` with zero deny receipts. [TAP RED](before.tap)
- PASS-after, exit 0. The production broker returned `PolicyDenied` for all three cross-tenant reads and each receipt matched its `decisionId`. The denied export emitted zero documents. GoGo read matched its digest, and direct SQL under the non-owner role returned only the caller's scoped row and digest. [TAP GREEN](after.tap)

## GitHub Actions

**PASS** on PR #176 head `3a4b375c245b7330560f616478059d56caa2c9c5` (the SA-fix commit; same code as candidate `d1f7a5d` plus this receipt): CI run [46045500894](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46045500894), job `integration-postgres` 140663849393 `success`, TAP line 832 `ok 6 - CrossTenantDocumentPolicyDenialAndDirectRLS`. The earlier 422 came from querying before the branch was pushed (the night pipeline pushes once after review).

## G1 #5 · Synthetic copied state và rollback

- Base `9decafac72907f37dba64525bbdd9d6ee34115cf`. Candidate là snapshot worktree `rs-2199b5c43dd3` của test và fixture. Candidate chưa có head SHA hoặc CI run. Job yêu cầu `integration-postgres`, lệnh `npm run test:it`.
- TAP case `G1 #5 copied GoGo state preserves scope, derivative fences and rollback`. Manifest SHA-256 `144c79d9f52d6cd86c4f5ca178650b15f56fadf7d0ef0e14e9eccf8c2f992b69`. Test xác minh manifest, bốn payload synthetic, Goal, plan, usage và W3 bytes trước khi seed original.
- Probe offline dùng Node 22.22.2, PostgreSQL 17.5 WASM (PGlite) và pgvector. Adapter chạy SQL thật theo role và dùng physical data directory snapshot tại điểm mà fixture CI chạy `CREATE DATABASE … TEMPLATE …`. Cả hai lượt dùng cùng manifest và assertion. RED chỉ thay lời gọi B → GoGo bằng `BrainQueries(fixtureBroker(...))` từ đường copy/restore của base.
- FAIL-before, exit 1. TAP ghi `Expected PolicyDenied for evidence.read, received []`. TAP đầy đủ ở `/tmp/g1-copied-sol/before.tap`, SHA-256 `9c4466c0b872db92a246ec0fd269d82ab4be6480cf644c6ed0ec7d8319876a4b`.
- PASS-after, exit 0. TAP ghi `# pass 2` và `# fail 0`. TAP đầy đủ ở `/tmp/g1-copied-sol/after.tap`, SHA-256 `9e0e4af6ff7a223623cfe9dbc7d8cfdf019b71316be3d599e2e4db5651293306`.

### TB / 2.01 và 2.02 · Scope trên cùng candidate

`BrainQueries.documents/export` là API method. Test gọi qua `PolicyGate`, `PrincipalBroker` và PostgreSQL. Production HTTP và connector route vẫn BLOCKED. Bốn lời gọi bị từ chối dưới đây ghi đúng `decisionId`, caller scope, target digest và operation. Export bị từ chối phát 0 document.

| Lời gọi | `decisionId` |
| --- | --- |
| B → GoGo read | `b0f01b7aa2b260118e5232c33bca17e97f90e6de05ac5619bdeee17fcc73a422` |
| GoGo → B read | `244d759a0bccbee38af02b9328ed682c4d85df4026fa1884f494ecd2ae802d97` |
| Company admin → Personal read | `53b434156cf8d0763f04d119f9dc6e374dd39cd94d2ef1a9b00fa6a065c3eddb` |
| GoGo → B export | `da35571a4d62befe49c4d4c4f9dbee194c14390259de2715eb557fc11b237110` |

Deployment binding `dev-fixture`, role policy digest `4fffd29b0d4cb3137e0d93ababf72d5233b4dcc18a207c4bcb1744a26a7123c5`. Cùng local ID `copied-document` trả GoGo `engineering/gogo` revision 2 và B `workspace-b/product-b` revision 1, mỗi bên khớp SHA-256 riêng trong manifest. Direct SQL bỏ predicate `scope_id`. `v2_app` có RLS active, mỗi caller GoGo, B, Company và Personal chỉ thấy một row trong scope của mình.

### TB / 2.03 · Original sau rollback

Chụp trước khi clone original một lần. Sau khi drop candidate và snapshot replay, mở pool mới vào original. Tập khóa, count và canonical digest từng row và toàn nhóm theo scope đều trùng. Thứ tự outbox giữ `1, 2, 3`. Journal original giữ sequence 0 và DB original có 0 denial.

| Bảng | Scope | Count trước/sau | Canonical digest trước/sau |
| --- | --- | ---: | --- |
| `documents` | GoGo | 1 | `418f854c40e8825291055d66c209f745b0286cfea70cc457873239f3570c620a` |
| `documents` | B | 1 | `026658d0c409e8c8987f82b5178d064802e8fe12ba32d172e52aa1bed7c03262` |
| `documents` | Company | 1 | `06ba19c427f88e10c8c5e77c49faf3abab478d0c0eda9628adcc2a9a6c68dd00` |
| `documents` | Personal | 1 | `d6ab9e324fe7642059a5c31f52f24b1519d10639c1f8964b10c4adfbf4e4c2bd` |
| `goals` | GoGo | 1 | `253a6a8013b011548402cd9252716f954c0a62ea2079c86afdb2d639cd90a311` |
| `plan_versions` | GoGo | 1 | `c41463ce3fdb417bad2f69d457890a5b36cf1b5d94614365aba4921693c66004` |
| `approvals` | GoGo | 1 | `26f5424d9985d545d6636be89a3d8b4f67b3968250ed2c6f0e6f6bfe27ca9c74` |
| `usage_ledger` | GoGo | 1 | `2b69af8bfaaab3e71620dbba9f32519c5d82cf2cbefae6989d214583aa954e7b` |
| `outbox` | GoGo | 3 | `3c195e1b8886695703887f7cbe167c30ab2348bad45b1808dac4895f259abedf` |

Năm bảng control rỗng ở ba scope còn lại. Khi chỉ đổi `outbox.body.reference.digest` trong transaction trên original, count giữ nguyên. Đối soát báo đúng `outbox organization|gogo-labs|engineering|gogo ["goal-1","2"] digest`. Sau khi rollback transaction thử, snapshot khớp lại.

### TB / 1.05 · Tombstone và replay

Target `organization|gogo-labs|engineering|gogo/copied-brain/copied-document`. Đã đọc `v2.documents` qua query/export, `v2.memory_versions` qua `readMemoryVersion` và `v2.artifacts` qua `readArtifact`. Tại journal sequence 0, query và export trả 1 document, memory hiện hữu, artifact giải mã ra đúng payload. Sau `Recovery.apply` trên candidate và sau replay snapshot cũ đến sequence 1, query/export đều trả 0, memory vắng mặt, artifact trả `artifact_unavailable` trước decrypt. Propagation V2-031–035 ngoài ba store đã đo vẫn OPEN.

### #5:Acceptance criteria / 2.01 · V1 approval parity

**OPEN – thiếu production import caller.** Manifest pin W3 algorithm 1, hai SHA-256 của approval bytes, V1 approval digest `df0ef7bbd3d400a99e82206a9bfe7bef803406d72444b4694dff89c9775e783f`, actor `12345678`, expected `eligible` khi mapping khớp và `history_only` khi lệch. Contract test W3 offline PASS. Caller của `importDisposition` hiện nằm trong contract test. Fixture snapshot đọc approval V2 đã được persist, còn V1 import và readback parity vẫn OPEN.

### Gate offline

- PASS `typecheck`, `lint`, `build`, `check:lock`, `check:registers`, `check:brain`, `check:execution`, `check:build`. Test liên quan PASS 375, skip 1 là suite PostgreSQL container.
- `npm test` rộng chạy 1.402 test, 1.389 PASS, 5 FAIL, 8 skip. Hai lỗi `runner-guard` tái hiện từ source base `9decafa`. Ba test BR-20 của suite rộng thử mở loopback và bị sandbox chặn bằng `listen EPERM`.

**BLOCKED** · Exact-head `integration-postgres` RED/GREEN, điều kiện `receipt:V2-035.core`, dữ liệu production, real route và việc cần Owner hoặc secrets. Issue #5 vẫn OPEN.
