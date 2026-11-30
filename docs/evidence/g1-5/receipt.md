# G1 #5 AC 2.01 · Cross-tenant document policy receipt

- Candidate SHA `d1f7a5da1fe975451f13849c11303eb1de6a7834`. Base SHA `da76b10c056d195e9b62134af4975ee3811bb496`.
- Offline replay used Node 22.22.2 and PGlite PostgreSQL 17.5 with pgvector. The probe ran the candidate's `crossTenantDocumentCase` against a serial, role-aware PGlite adapter with the integration bootstrap, seed and restore fixtures.
- FAIL-before, exit 1. The probe substitutes the legacy fixture broker only for the cross-tenant document reads. Product B → GoGo returned `[]` with zero deny receipts. [TAP RED](before.tap)
- PASS-after, exit 0. The production broker returned `PolicyDenied` for all three cross-tenant reads and each receipt matched its `decisionId`. The denied export emitted zero documents. GoGo read matched its digest, and direct SQL under the non-owner role returned only the caller's scoped row and digest. [TAP GREEN](after.tap)

## GitHub Actions

**PASS** on PR #176 head `3a4b375c245b7330560f616478059d56caa2c9c5` (the SA-fix commit; same code as candidate `d1f7a5d` plus this receipt): CI run [46045500894](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46045500894), job `integration-postgres` 140663849393 `success`, TAP line 832 `ok 6 - CrossTenantDocumentPolicyDenialAndDirectRLS`. The earlier 422 came from querying before the branch was pushed (the night pipeline pushes once after review).

## G1 #5 · Synthetic copied state và rollback

- F-03 **BLOCKED**. Base `9decafac72907f37dba64525bbdd9d6ee34115cf`, HEAD `064d63fd221208f2b29604c8a05df456948ac818`. GitHub trả 422 `No commit found for SHA` khi đọc HEAD. Truy vấn GitHub Actions theo SHA và event `pull_request` trả về 0 run cho cả hai. Còn thiếu run/job và TAP RED/GREEN của `integration-postgres`.
- Chạy lại offline bằng PGlite với cùng manifest và assertion. Base chưa có case nên probe dùng case từ HEAD với source base và `fixtureBroker` cho lượt B → GoGo. Assertion fail vì nhận `[]` thay vì `PolicyDenied`. Trên HEAD, case qua production broker PASS, gồm cả rollback và kiểm tra B sau apply/replay. TAP cục bộ tại `/tmp/g1-safix.ApGjq6/{before,after}.tap`.
- TAP case `G1 #5 copied GoGo state preserves scope, derivative fences and rollback`. Manifest SHA-256 `144c79d9f52d6cd86c4f5ca178650b15f56fadf7d0ef0e14e9eccf8c2f992b69`. Test xác minh manifest, bốn payload synthetic, Goal, plan, usage và W3 bytes trước khi seed original.
- Probe ban đầu dùng Node 22.22.2, PostgreSQL 17.5 WASM (PGlite) và pgvector. Adapter chạy SQL theo role và dùng physical data directory snapshot tại điểm mà fixture CI chạy `CREATE DATABASE … TEMPLATE …`. Cả hai lượt dùng cùng manifest và assertion. RED thay lời gọi B → GoGo bằng `BrainQueries(fixtureBroker(...))`.
- FAIL-before, exit 1. TAP ghi `Expected PolicyDenied for evidence.read, received []`. TAP đầy đủ ở `/tmp/g1-copied-sol/before.tap`, SHA-256 `9c4466c0b872db92a246ec0fd269d82ab4be6480cf644c6ed0ec7d8319876a4b`.
- PASS-after, exit 0. TAP ghi `# pass 2` và `# fail 0`. TAP đầy đủ ở `/tmp/g1-copied-sol/after.tap`, SHA-256 `9e0e4af6ff7a223623cfe9dbc7d8cfdf019b71316be3d599e2e4db5651293306`.
- F-01 FAIL-before/PASS-after trên cùng probe PGlite. Đổi digest và tăng revision của `brain/document` trong transaction giữ nguyên count. Snapshot cũ cho lọt thay đổi. Snapshot mới bắt đúng row và khớp lại sau rollback. TAP trong `/tmp/g1-copied-astra-fix/`, `before-f01.tap` exit 1, `after-clean.tap` exit 0.
- F-02 FAIL-before/PASS-after trên PGlite. Probe lần lượt mô phỏng tombstone mất điều kiện scope ở `apply` và ở `replay`. Test cũ bỏ sót B ở cả hai lượt. Test mới bắt lỗi ở đúng lượt và case nguyên vẹn đọc đúng revision/digest của B qua API và SQL dưới caller B. TAP trong `/tmp/g1-copied-astra-fix/`, `before-f02-{apply,replay}.tap` exit 1, `after-f02-{apply,replay}.tap` và `after-clean.tap` exit 0.

### TB / 2.01 và 2.02 · Scope trên cùng candidate

`BrainQueries.documents/export` là API method. Test gọi qua `PolicyGate`, `PrincipalBroker` và PostgreSQL. Production HTTP và connector route vẫn BLOCKED. Bốn lời gọi bị từ chối dưới đây ghi đúng `decisionId`, caller scope, target digest và operation. Export bị từ chối phát 0 document.

| Lời gọi | `decisionId` |
| --- | --- |
| B → GoGo read | `b22c5bf83bcc3cbe2a7745f08b2457f514d7ace1a75ea48b93704f167acb1f21` |
| GoGo → B read | `bface72946fbbc6059463c8d746c65dab0de98212ea172da7e1ebba2e581b03f` |
| Company admin → Personal read | `47dc884e10afda6c662dcad21f382a3a6bb61dd3146cd92b8e7d368d6ee0825b` |
| GoGo → B export | `8227b9fc88c11fea70fa917cf28c5828061471bd6c0e2cfa5c58197321f6ec55` |

Deployment binding `dev-fixture`, role policy digest `4fffd29b0d4cb3137e0d93ababf72d5233b4dcc18a207c4bcb1744a26a7123c5`. Cùng local ID `copied-document` trả GoGo `engineering/gogo` revision 2 và B `workspace-b/product-b` revision 1, mỗi bên khớp SHA-256 riêng trong manifest. Direct SQL bỏ predicate `scope_id`. `v2_app` có RLS active, mỗi caller GoGo, B, Company và Personal chỉ thấy một row trong scope của mình.

### TB / 2.03 · Original sau rollback

Chụp trước khi clone original một lần. Sau khi drop candidate và snapshot replay, mở pool mới vào original. Tập khóa, count và canonical digest từng row và toàn nhóm theo scope đều trùng. Thứ tự outbox giữ `1, 2, 3`. Journal original giữ sequence 0 và DB original có 0 denial.

| Bảng | Scope | Count trước/sau | Canonical digest trước/sau |
| --- | --- | ---: | --- |
| `documents` | GoGo | 2 | `4dc088741792fb251c023ece1004b0ea76daa083737f2116a20e39e20b3dcd97` |
| `documents` | B | 2 | `9e9d0fc34dc355bd1b3124c196832baaa359745585b13f8b737db54ec66be8ff` |
| `documents` | Company | 2 | `4398733d711a3fcb01836b05e4311d91f0657bf336ed397de4e1a49e4139f69a` |
| `documents` | Personal | 2 | `3dd0061c3dfe057ae813d283ffea369544a4dc5e07ac8a8454e0824ed495e1ab` |
| `goals` | GoGo | 1 | `253a6a8013b011548402cd9252716f954c0a62ea2079c86afdb2d639cd90a311` |
| `plan_versions` | GoGo | 1 | `c41463ce3fdb417bad2f69d457890a5b36cf1b5d94614365aba4921693c66004` |
| `approvals` | GoGo | 1 | `d74e33e3626baa4b2f238cfeaae79ce3ba3fb7de9d501e737b272f6dd0b03fd3` |
| `usage_ledger` | GoGo | 1 | `2b69af8bfaaab3e71620dbba9f32519c5d82cf2cbefae6989d214583aa954e7b` |
| `outbox` | GoGo | 3 | `b7b8014a122481c7dfe6206160109224211a888a0fe4d72d7c4632211ed3b25f` |

Năm bảng control rỗng ở ba scope còn lại. Hai khóa document mỗi scope là `brain/document` và `copied-brain/copied-document`. Trong transaction thử trên original, đối soát bắt riêng digest đổi ở `outbox ["goal-1","2"]` và `documents ["brain","document"]` của GoGo khi count giữ nguyên. Sau rollback transaction thử, snapshot khớp lại.

### TB / 1.05 · Tombstone và replay

Target `organization|gogo-labs|engineering|gogo/copied-brain/copied-document`. Đã đọc `v2.documents` qua query/export, `v2.memory_versions` qua `readMemoryVersion` và `v2.artifacts` qua `readArtifact`. Tại journal sequence 0, query và export trả 1 document, memory hiện hữu, artifact giải mã ra đúng payload. Sau `Recovery.apply` trên candidate và sau replay snapshot cũ đến sequence 1, query/export của GoGo đều trả 0, memory vắng mặt, artifact trả `artifact_unavailable` trước decrypt. B vẫn đọc được document cùng local ID ở cả hai lượt với revision 1 và digest `5e009f48fe53721175be7cdbfe54a793916fddd46331fce52e6fdc9c63a4def6`. Propagation V2-031–035 ngoài ba store đã đo vẫn OPEN.

### #5:Acceptance criteria / 2.01 · V1 approval parity

**OPEN – thiếu production import caller.** Manifest pin W3 algorithm 1, hai SHA-256 của approval bytes, V1 approval digest `df0ef7bbd3d400a99e82206a9bfe7bef803406d72444b4694dff89c9775e783f`, actor `12345678`, expected `eligible` khi mapping khớp và `history_only` khi lệch. Contract test W3 offline PASS. Caller của `importDisposition` hiện nằm trong contract test. Fixture snapshot đọc approval V2 đã được persist, còn V1 import và readback parity vẫn OPEN.

### Gate offline

- PASS `typecheck`, `lint`, `build`, `check:lock`, `check:registers`, `check:brain`, `check:execution`, `check:build`. Probe PGlite sau sửa PASS 3, skip 0.
- `npm test` offline chạy 1.402 test, 1.389 PASS, 5 FAIL, 8 skip, gồm suite PostgreSQL container. Hai lỗi `runner-guard` tái hiện từ source base `9decafa`. Ba test BR-20 thử mở loopback và bị sandbox chặn bằng `listen EPERM`. TAP ở `/tmp/g1-copied-astra-fix/offline-test.tap`.

**BLOCKED** · Exact-head `integration-postgres` RED/GREEN, điều kiện `receipt:V2-035.core`, dữ liệu production, real route và việc cần Owner hoặc secrets. Issue #5 vẫn OPEN.

### AC 2.01 · Pinned V1 journal và mốc RED

- Base `0637efec6ac3ce90f67c29a065ba8d05c17006db`. Thay đổi đang ở worktree. SHA commit RED, SHA final HEAD và run/job URL đều chưa có.
- Watermark V1 `93e33d7e46cfb444adac8e53ec07478545569146`. SHA-256 manifest #193 `144c79d9f52d6cd86c4f5ca178650b15f56fadf7d0ef0e14e9eccf8c2f992b69`. SHA-256 [V1 journal](../../../test/fixtures/g1-5/v1-journal.json) `4e87c6391e6f06113096a6c4f143cdc4db4284e93e5d6f4c160648dccd86cd8a`.
- Kiểm tra offline PASS. SQLite dùng DDL của `src/goal-journal.js` tại watermark đọc lại 1 Goal, 1 plan revision, 1 W3 approval và 2 event theo thứ tự `1, 2`. Source keys, digest từng record, W3 plan/manifest bytes, combined digest, actor `12345678` và `decidedAt` khớp fixture.
- TAP case `G1 #5 copied GoGo state preserves scope, derivative fences and rollback`. Entry point `importV1Goal` gọi sau `checkCopy`, qua tenant broker trên candidate #193. Sau khi đóng và mở pool, test so lại snapshot có approval V2 seed rồi đòi source key `legacy-goal`. Assertion RED dự kiến là `V1 source key missing after candidate reopen with seeded V2 approval`.
- Gate offline PASS `typecheck`, `lint`, `build`, `check:lock`, `check:registers`, `check:brain`, `check:execution`, `check:build`. TAP contract/persistence liên quan PASS 72/72, zero skip. Log tại `/tmp/g1-v1-import-sol/focused.tap`.
- `npm test` offline có 1.418 PASS, 5 FAIL, 9 SKIP. Chạy lại năm lỗi trên bản archive sạch của HEAD cho cùng kết quả. Hai runner-guard nhận `null` thay cho `SIGKILL`. Ba BR-20 gặp `listen EPERM` trên loopback. TAP tại `/tmp/g1-v1-import-sol/offline.tap` và `/tmp/g1-v1-import-sol/base-unrelated.tap`.
- **BLOCKED**. Lane dùng PostgreSQL 17 + pgvector qua Docker. Worktree chỉ có PostgreSQL client và phiên này không chạy Docker hoặc mạng. Chưa quan sát RED, GREEN, RLS readback, các biến thể reject/mapping hoặc rollback #193 qua lane PostgreSQL. Persist và đối chiếu binding chờ RED thật. Dữ liệu V1 thật, real route, Owner, secrets, Docker local và M/H vẫn BLOCKED.
