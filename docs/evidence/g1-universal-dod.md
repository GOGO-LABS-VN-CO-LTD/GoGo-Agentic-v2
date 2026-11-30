# G1 · Evidence cho E2E và operational signals

Refs #2. Mốc đối chiếu `9decafac72907f37dba64525bbdd9d6ee34115cf` (`develop`). Cả tám AC dưới đây giữ **OPEN**, gate `core`. **PASS** áp dụng cho assertion và lane ghi trên từng dòng. **OPEN** là nghĩa vụ còn thiếu receipt. **BLOCKED** chỉ trạng thái thu receipt, kèm điều kiện mở lane.

| Ký hiệu | Tested SHA, lane và receipt dùng trong bảng |
| --- | --- |
| **PG** | `9decafac72907f37dba64525bbdd9d6ee34115cf`, push `develop`, run `46165004483`, job `integration-postgres` `141040608012`, Blacksmith Ubuntu 26.04. Caller CI chạy `npm run test:it` → [postgres.test.ts](../../test/integration/postgres.test.ts). [Job](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46165004483/job/141040608012) |
| **V2** | Cùng tested SHA và run `46165004483`, job `v2` `141040607760`, Blacksmith Ubuntu 26.04, Node 22.22.2. [CI](../../.github/workflows/ci.yml#L116) gọi `npm run check` → [`npm test`](../../package.json), gồm các file `test/contracts/*.test.ts` và các TAP W/A/U dưới đây. [Job](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46165004483/job/141040607760) |
| **S3 approve** | PR #162, fixture SHA `b9d82de115fa76e70552a47579f3e1277bf65fa6`; run `46027965254`, jobs `140604153068` / `140604155861`. Lane S4 `scenario=app`, protected `develop`. Job `observe` cấu hình Mac ARM64 `gogo-shared`, group `gogo-admission-control`. `timeout-canary` skip do chỉ chạy cho `scenario=timeout`. [Run](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46027965254) · [Workflow fixture](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/blob/b9d82de115fa76e70552a47579f3e1277bf65fa6/.github/workflows/trusted-admission-e2e.yml#L47) |
| **S3 revoke** | Cùng PR #162 và fixture SHA `b9d82de115fa76e70552a47579f3e1277bf65fa6`; run `46028719696`, jobs `140606723686` / `140606725514`. Cùng lane và runner labels với S3 approve. `timeout-canary` skip cùng điều kiện. [Run](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46028719696) |

Receipt CI và S3 lấy từ hồ sơ G1 và S4 checkpoint đã lưu. Các nguồn cho nghĩa vụ gồm [AC register](../ac-register.json), [ADR 0001](../adr/0001-v2-architecture.md), [ADR 0002](../adr/0002-workspace-and-ci.md), [contracts](../contracts.md), [persistence](../persistence.md) và `dev/handoffs/agentic-v2/plan-v2.md` §§4–5, V2-001–004, V2-023. Các dòng OPEN chưa có tested SHA/run đủ assertion.

## Issue 2 E2E

**`#2:Universal Definition of Done / 1.05`** · [Nguồn AC](../ac-register.json#L264)

| Nghĩa vụ nguồn | Caller → assertion hoặc receipt cần thu | Kết quả · đầu mối / lane |
| --- | --- | --- |
| #2 AC2.04 · durable replan fence | [`PolicyCommands.prepareReplan` → `execute`](../../test/integration/postgres.test.ts#L3342). Replay cùng command cho cùng kết quả. Head sang plan thay thế, epoch +1, admission đóng, một task fence, approval cũ bị deny. | **PASS** · PG TAP 71 `MaterialReplanPersistsTaskFenceAndKeepsPriorEvidence`. |
| #2 AC2.02 · Owner approval | [`recordOwnerDecision` → `requireEffect`](../../test/contracts/admission.test.ts#L76). Worker giả Owner, approval stale hoặc sai scope/revision bị từ chối. | **PASS** · V2 TAP A3 ở contract boundary. **OPEN** · #2/#16, Owner route thật cần receipt decision → effect qua binding được duyệt. |
| #2 AC2.03 · stale reasoning | [`validateReasoningOutput`](../../test/contracts/admission.test.ts#L52) từ chối checkpoint sai Goal, revision/config stale và artifact ngoài grant. | **PASS** · V2 TAP A2 ở contract boundary. **OPEN** · #2/#4, PG/consumer lane cần receipt cho route reasoning đang dùng. |
| #2 AC2.01 · `V1/#105/01` | [`legacyRuntimeDigest` v2](../../test/contracts/wire.test.ts#L123) giữ digest khi đổi topic-only. | **PASS** · V2 TAP W3 cho digest. **OPEN** · #2/#16, lane CLI/Telegram cần readback approval còn hiệu lực và không repost plan. |
| #2 AC2.01 · `V1/src/goal-approval.js/01` | [`legacyRuntimeDigest` v1/v2 → `verifyImportedApproval` → `importDisposition`](../../test/contracts/wire.test.ts#L123). Golden bytes, altered bytes bị deny, mapping drift đưa về `history_only`. | **PASS** · V2 TAP W3 cho scrubbed vectors. **OPEN** · #2, approved config lane cần so file-backed và SSM-only qua caller thực. |
| #2 AC2.01 · `V1/README.md/02` | CLI/serve/watcher → so file và SSM, đọc lại approval reference sau source drift. | **OPEN** · #2, config parity lane. Thu live SSM receipt **BLOCKED** chờ binding được cấp. |
| #2 AC2.01 · `V1/bin/gogo-agentic.js/01` | CLI/serve → explicit/ambient/SSM precedence, startup báo đúng effective source. | **OPEN** · #2, isolated config lane cần caller transcript. |
| #2 AC2.01 · `V1/src/runtime-config.js/01` | Runtime loader → explicit local thắng SSM, từ chối symlink hoặc file sai owner/mode. | **OPEN** · #2, isolated config lane cần runtime receipt. |
| #2 AC2.01 · `V1/scripts/setup-runtime-ssm.mjs/01` | Operator config lane đối chiếu V1/V2 document, phạm vi thay đổi được phép và rollback về đúng version SSM trước đó. | **OPEN** · #2/Ops. **BLOCKED** chờ namespace, credential và cửa sổ Owner cấp. |
| #2 AC2.01 · `V1/test/runtime-config.test.js/01` | Trusted config → Owner binding đối chiếu numerical Telegram ID và GitHub identity qua authenticated caller. | **OPEN** · #2/#16, authorized identity lane cần receipt cho mapping và denial. |
| #2 AC2.01 · `V1/test/runtime-config.test.js/01` · decisions log mặc định | CLI/serve dùng trusted config không khai báo path → decisions log mặc định tắt, caller không tự mở log. | **OPEN** · #2, isolated config lane cần receipt qua caller. |
| #2 AC2.01 · `V1/test/runtime-config.test.js/01` · decisions log path | CLI/serve chỉ nhận trusted absolute path cho decisions log → chấp nhận path được khai báo trong trusted config, từ chối relative path và path từ nguồn không tin cậy. | **OPEN** · #2, isolated config lane cần receipt cho accept/deny. |
| #2 AC2.01 · `V1/test/runtime-config.test.js/01` · local config source | CLI/serve validate local config → từ chối config sai schema, báo đúng effective source khi nạp file hợp lệ. | **OPEN** · #2, isolated config lane cần startup transcript. |
| ADR 0001 parity pack · BE#914 / `V1/#160/01` | PR update qua conflicted Git index → đúng metadata, chỉ staged resolved files kể cả deletion, phân loại infra failure. | **OPEN** · #19/#20, isolated Git và trusted checks lanes. |
| ADR 0001 parity pack · CMS#272 / `V1/#161/01` | Review/fix → independent no-change re-review, hai no-op thì stop, authorized retry reset và giữ finding history. | **OPEN** · #22, approved review replay trên exact head. |
| ADR 0001 parity pack · #164 | `ProcessLifecycle.start/stop` → readiness trước signal, 20 lượt tải song song, không sót descendant; uncertain stop giữ quarantine. | **OPEN** · #18/Ops, booked load lane và lifecycle receipt. **BLOCKED** thu Docker/host receipt tại worktree. |
| ADR 0001 parity pack · BE#755 / `V1/#110/01` | Goal ingress → approval/review/Owner answer → checked PR → DEV acceptance, nối cùng Goal và exact PR head. | **OPEN** · #25, approved GoGo E2E. **BLOCKED** chờ Owner window và real route. |
| ADR 0001 · approval/reject/replan rehearsal | CLI/API → authenticated decision → reject → replacement approval và stale decision bị giữ ngoài admission. | **OPEN** · #2/#16/#27, authorized rehearsal. TAP 71 chỉ bao phủ phần PG fence và stale admission. |
| ADR 0001 · uncertain publication | Effect/PR publisher → lost response → authoritative remote readback, không redispatch khi outcome chưa rõ. | **OPEN** · #20/#27, approved remote lane. **BLOCKED** chờ repo/route thật được cấp. |
| ADR 0001 · restore trước revocation | [`Recovery.apply/restore` → `BrainQueries.documents`](../../test/integration/postgres.test.ts#L4990) giữ denial sau restore snapshot cũ. | **PASS** · PG TAP 105 `RestoreBeforeTombstoneStillDenies` cho fixture PG. |
| #2 MP3.02 · SSM binding | V1/V2 CLI, serve và watcher dùng đúng GoGo config/SSM versions và giữ binding qua handback. | **OPEN** · #2/Ops, approved cutover rehearsal. **BLOCKED** chờ SSM access và Owner window. |
| #2 MP3.02 · Telegram binding | Bot/Owner/topic binding thực → một update hoặc callback được nhận đúng GoGo scope bằng binding cũ. | **OPEN** · #2/#16/Ops. **BLOCKED** chờ bot credential, route và Owner window. |
| #2 MP3.02 · OpenRouter binding | Worker dùng đúng GoGo route/account và ghi served model/receipt. | **OPEN** · #2/Ops. **BLOCKED** chờ credential và spend window. |
| #2 MP3.03 · deny poller thứ hai | Telegram replay: start candidate khi poller đã giữ quyền → candidate bị từ chối, mỗi update replay được xử lý đúng một lần. Trong suốt rehearsal, chỉ V1 poll production. | **OPEN** · #2/#28/Ops, isolated replay lane cần receipt cho denial và update dedupe. |
| #2 AC1.06 · normal rollback | [ADR normal](../adr/0001-v2-architecture.md#L116) → quiesce V2, chạy lại pinned V1 một mình, `v1_serving_alone_at - both_down_at ≤ 1800 s`. | **OPEN** · #2/#27–28/Ops. **BLOCKED** chờ cửa sổ normal độc lập và real route. |
| #2 AC1.06 · forced rollback | [ADR forced](../adr/0001-v2-architecture.md#L117) → PostgreSQL/Temporal down, fence ở OS, chạy lại pinned V1 một mình, cùng ngưỡng ≤1.800 giây. | **OPEN** · #2/#27–28/Ops. **BLOCKED** chờ cửa sổ forced độc lập, host access và real route. |

Các dòng inventory #2 về backlog, roadmap, current state và ADR hệ thống cũ dẫn tới reconciliation thiết kế/issue snapshot. Chúng cung cấp nguồn truy vết. Vector runtime của các issue hỗ trợ giữ phạm vi sau đây trong lần đối chiếu watermark `93e33d7`. Mỗi dòng cần V2 SHA, assertion và receipt đúng caller. [Inventory](../parity/v1-parity-inventory.md) · [Delta register](../v1-delta-register.md#L23)

| V1 delta · đầu mối | Caller → observable cần giữ | Kết quả · lane |
| --- | --- | --- |
| #224 · V2 #20 | PR-update và review-fix → named live base tip đúng, base drift hoặc lookup fail → giữ push. | **OPEN** · GitHub readback; **BLOCKED** chờ repo/route. |
| #225 · V2 #16 | Owner-question delivery → reopen topic, restart, nhận đúng một answer; topicless Dashboard vẫn nhận. | **OPEN** · **BLOCKED** chờ Telegram/Owner lane. |
| #226 · V2 #20 | PR-update observer + GitHub wrapper → AWS expiry giữ approval, resume đúng checkpoint một lần. | **OPEN** · **BLOCKED** chờ session AWS được phép thử expiry. |
| #228 · V2 #25 | Goal BE#755 → review, Owner answer, merge, DEV acceptance cùng linkage. | **OPEN** · **BLOCKED** chờ GoGo live window. |
| #229 · V2 #18 | `ProcessLifecycle.start/stop` → readiness trước stop, 20 lượt contended không còn descendants. | **OPEN** · **BLOCKED** chờ exact-head Linux/Docker receipt `VerifiedStopUnder20ContendedRuns`. |
| #230 · V2 #20 | Red-CI observer → một rerun hoặc reviewed fix, restart giữ idempotency. | **OPEN** · **BLOCKED** chờ GitHub/Owner lane. |
| #234 · V2 #22 | Independent review, PR-update và review-fix → missing prior finding ID được repair một lần rồi từ chối closure. | **OPEN** · review replay qua cả ba caller. |
| #233 · V2 #16 | Telegram và CLI `/goal-new` → tranh chấp replace cancelled Goal vẫn tạo một Goal, một planning charge. | **OPEN** · **BLOCKED** chờ route Telegram/CLI được duyệt. |
| #236 · V2 #9 | `/goal-new` → planner retry thấy lỗi trước, Owner feedback chỉ chứa subtype cho phép. | **OPEN** · **BLOCKED** chờ planner/Owner route. |
| #237 · V2 #18 | `ProcessLifecycle.stop` → KILL đã xác nhận mới release, thiếu exit/cleanup thì `stop_unconfirmed` và giữ quarantine. | **OPEN** · **BLOCKED** chờ Linux/Docker receipt cho hai outcome. |
| #235 · V2 #23 | Evidence pin/archive và stdout/stderr → redaction theo version, pin v1 còn verify sau xóa source. | **OPEN** · isolated replay qua caller với dữ liệu công khai. |
| #239 · V2 #12 | Approval → preflight → builder/checks gắn cùng fetched SHA; run sau resolve lại, fetch lỗi thì từ chối. | **OPEN** · local Git origin qua caller được nối. |
| #243 · V2 #22 | Review parser/priority/prior-ID dùng cùng finding headers; prose `[Pn]` không tạo finding. | **OPEN** · isolated review replay MobileApp#680. |
| #245 · V2 #20 | CI-fix đọc checks và statuses exact head khi required rỗng; check PASS trùng tên không giấu app fail/pending. | **OPEN** · **BLOCKED** chờ exact-head GitHub readback MobileApp#682. |

## Issue 2 operational signals

**`#2:Universal Definition of Done / 3.02`** · [Nguồn AC](../ac-register.json#L339)

| Nghĩa vụ nguồn | Caller → observable | Kết quả · đầu mối / lane |
| --- | --- | --- |
| ADR replan · fence | `PolicyCommands.execute` → [`task_fences`, `goal_heads`, stale decision](../../test/integration/postgres.test.ts#L3417). Scope epoch tăng, admission đóng, deny code `current_owner_approval_required` tra qua `decisionId`. | **PASS** · PG TAP 71, durable PG evidence. |
| ADR replan · evidence cũ | Cùng caller → đọc lại `policy_decisions` theo ID cũ, giữ nguyên target digest; finding và approval lịch sử vẫn có. | **PASS** · PG TAP 71, durable PG evidence. |
| ADR failure detector · dual-poll | Watcher/Telegram/OS → epoch, poller identity, webhook/409, xác nhận poll cũ dừng và detector phát signal khi có poller thứ hai. | **OPEN** · #2/#28 + V2-023. **BLOCKED** chờ bot window, host và collector thật. |
| ADR normal · clock/fence | Operator → `both_down_at` và `v1_serving_alone_at` cùng clock, V2 exclusion và pinned/serving V1 SHA, kết quả ≤1.800 s. | **OPEN** · #27–28/Ops. **BLOCKED** chờ normal rehearsal. |
| ADR normal · đối soát | Operator → byte comparison của journal/topic/offset trước restart; đối ledger last V2-confirmed / first V1-delivered, không trùng confirmed, không bỏ pending, stale callback bị deny. | **OPEN** · #27–28/Ops. **BLOCKED** chờ normal rehearsal. |
| ADR forced · clock/fence | Operator → hai mốc cùng clock, outage PG/Temporal, identity của OS fence và poll/writer exclusion, pinned V1 phục vụ ≤1.800 s. | **OPEN** · #27–28/Ops. **BLOCKED** chờ forced rehearsal. |
| ADR forced · đối soát | Operator → snapshot/ledger độc lập, abandoned Goals, watermark và gap, unknown effects được quarantine và có owner readback; đối original files/cursors. | **OPEN** · #27–28/Ops. **BLOCKED** chờ forced rehearsal và remote readback. |

### Baseline G1 theo plan §5.1–5.3

Mỗi phép đo cần revision/config, host/runner, adapter mode, khoảng đo, unit, tử/mẫu, cohort, missingness và receipt. §5.2 dùng cùng dữ liệu cho stop sheet và guardrail. Dossier CI và TAP chỉ cung cấp nguồn đầu vào ghi ở từng dòng.

| Phép đo bắt buộc | Caller / nguồn → receipt còn thiếu | Kết quả · đầu mối / lane |
| --- | --- | --- |
| Daily arrivals | V1 read-only journal → distinct Goal/ngày và coverage. | **OPEN** · DEV/Ops, snapshot lane; chưa có run. |
| Daily completions | Cùng journal → distinct completed Goals/ngày, terminal outcome. | **OPEN** · DEV/Ops, snapshot lane; chưa có run. |
| Concurrency | Ordered Goal/worker events → overlap theo role/repo; phân biệt admitted Goals và occupied slots. | **OPEN** · DEV/Ops, snapshot lane; chưa có run. |
| Queue time | Eligible → start, sample count, distribution và cohort. | **OPEN** · DEV/Ops, snapshot lane; chưa có run. |
| Active time | Ordered running intervals → active E2E, loại thời gian Owner wait khỏi active. | **OPEN** · DEV/Ops, snapshot lane; chưa có run. |
| Owner wait | Journal question → answer → thời gian chờ và wall time. | **OPEN** · DEV/Ops, snapshot lane; chưa có run. |
| Failure/recovery | V1 journal → số lỗi, outcome, recovery duration và missingness. | **OPEN** · DEV/Ops, snapshot lane; chưa có run. |
| Cost coverage | Join `goal_cost_calls` theo Goal/node/run/attempt → phần billed/estimated/unknown. | **OPEN** · DEV/Finance, authorized cost snapshot; **BLOCKED** chờ dữ liệu được cấp. |
| Actual CI minutes / distinct SHA | Actions jobs → billed minutes, runner occupancy, retry/skip và dedupe SHA. Có run `46165004483` làm nguồn job IDs. | **OPEN** · DEV CI/Infra, Actions read-only; thiếu phép đo và receipt thời lượng. |
| V1/DEV headroom | Matched host peak collector → CPU, memory, swap, disk, queue/start và poll gap trước/trong/sau; numeric stop sheet. | **OPEN** · Ops, authorized host lane; **BLOCKED** chờ cửa sổ đo. |
| Storage growth | Host/PG sampler → disk growth theo interval, WAL và free-space headroom. | **OPEN** · Ops, authorized host lane; chưa có run. |
| Backup interval | Backup inventory → timestamps, gaps, scope và key custody. | **OPEN** · Ops, backup lane; chưa có run. |
| DB restore watermark | Recovery/journal readback → source/candidate head, watermark và coverage đại diện. PG TAP 105 có head sequence `3` trong fixture. | **OPEN** · #5/Ops, authorized backup/restore lane; thiếu baseline đại diện. |
| Safe-reopen time | Restore observer → elapsed tới lúc authority/denial replay và gate được phép mở. PG TAP 105 kiểm điều kiện mở. | **OPEN** · #5/Ops, authorized backup/restore lane; thiếu run timing. |

## Issue 3 E2E

**`#3:Universal Definition of Done / 1.05`** · [Nguồn AC](../ac-register.json#L802)

| Nghĩa vụ nguồn | Caller → assertion hoặc receipt cần thu | Kết quả · đầu mối / lane |
| --- | --- | --- |
| #3 AC2.03 · approve → admit | Owner ledger → publisher → [S4 `appEvidence`](../../tools/trusted-admission/e2e.ts#L218). Approval `a88b429c97397e490538a2709fc4f89e` (ledger `140594955904`), generation 3 admit, checks success và PR CLEAN. | **PASS** · S3 approve, check `observe` / `S4 app`. |
| #3 AC2.03 · revoke cùng SHA | Owner revoke tombstone `140606694875` → publisher → S4 app, `prior_run=46027965254`. Decision deny/failure, PR BLOCKED. | **PASS** · S3 revoke, check `observe` / `S4 app`. |
| #3 AC1.04/AC2.01 · V1 CI compatibility | `V1/.github/workflows/ci.yml/01`, V1 #212 → clean build và workload tương thích Mac `gogo-pool`, event PR/push và quyền read-only; đối actual Mac driver occupancy với Linux. | **OPEN** · DEV CI/Infra, Mac lane. **BLOCKED** thu receipt chờ Mac booking và clean-checkout run. |
| #3 AC2.01 · aggregate-only | S4 `aggregate-only` fixture #161 `72a4fe6b889b64eff16ed192bf12c5536f30418c`, observer revision `4e04d65e6ce203ecf83205ca1e2b9445a01251df`. Legacy aggregate xanh (run `45990973672`, job `140480121858`), incomplete executor `45991076836` bị deny `Missing successful host gate`, full control `45991701803`. | **PASS** · S4 Mac `observe` check `aggregate-only`, run [`45992509396`](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/45992509396), artifact `admission-e2e-1/manifest.json`. |
| #3 AC2.01 · `V1/.gitignore/01` | Git index trên isolated checkout → Agentic state/env/dependencies bị exclude, không lọt tracked artifacts. | **OPEN** · DEV CI, isolated checkout; thiếu vector receipt. |
| #3 AC2.01 · `V1/benchmarks/smoke.json/01` | Frozen V1 smoke entry → pass/fail từng case và SHA, map fixture V2 tương ứng. | **OPEN** · DEV CI, frozen V1 lane. |
| #3 AC2.01 · `V1/bin/gogo-agentic.js/02` | Installed V2 CLI help → command syntax và execution gates nhìn thấy được. | **OPEN** · DEV CI/#16, installed CLI lane. |
| #3 AC2.01 · `V1/bin/gogo-agentic.js/35` | Installed V2 CLI doctor → readiness trả đúng cấu hình hợp lệ và incomplete. | **OPEN** · DEV CI/#16, installed CLI lane. |
| #3 AC2.01 · `V1/docs/INSTALL-RUN-BENCHMARK.md/01` | Clean install → benchmark fixture receipt và riêng authorized real-agent receipt. | **OPEN** · DEV CI/Ops; real-agent lane **BLOCKED** chờ route/spend window. |
| #3 AC2.01 · `V1/package-lock.json/01` | Frozen V1 clean install và V2 lock/toolchain → frozen inputs, check và build receipt trên từng revision tương ứng. | **OPEN** · DEV CI, frozen V1 và V2 clean-checkout lanes; V2 job riêng chưa đủ cặp. |
| #3 AC2.01 · `V1/package.json/01` | Clean checkout Node 22 → hai CLI entry points và root check command, ghi exit result mỗi caller. | **OPEN** · DEV CI/#16, installed CLI lane; V2 root check đã có job V2. |
| #3 AC2.03 · live expiry | Approval còn hạn → observe success → invalidator theo thời gian → check failure và PR blocked cùng SHA, chưa có revoke mới. | **OPEN** · DEV CI/Owner, S4 App lane. **BLOCKED** chờ fixture, approval và protected dispatch. |
| #3 AC2.03 · `newest-failed` live | S4 app → trên cùng SHA/App/context, GitHub `filter=latest` chọn ID cao nhất failure dù có success cũ. | **OPEN** · DEV CI/Owner, S4 App lane. **BLOCKED** chờ fixture live có cặp checks phù hợp. |
| #3 AC2.04 · material replan → replacement request | Nối replan ID/epoch với controller request mới, stale completion bị fence, chỉ replacement được admit, đọc lại old decision/receipt. PG TAP 71 có fence và old evidence ở DB. [TA3-F-04](../../test/tools/trusted-admission-publisher.test.ts#L669) kiểm `markPending` và publication theo request. | **OPEN** · DEV CI/#2, combined PG + S4 rehearsal. **BLOCKED** phần App chờ approved protected fixture. |

## Issue 3 operational signals

**`#3:Universal Definition of Done / 3.02`** · [Nguồn AC](../ac-register.json#L877)

| Nghĩa vụ nguồn | Caller → observable | Kết quả · đầu mối / lane |
| --- | --- | --- |
| S4 canonical success snapshot | Publisher → S4 `appEvidence` đọc exact SHA/App/context, một canonical ID với `success` và `admit=true`; đối request/verified executor. | **PASS** · S3 approve, `observe` / `S4 app`. |
| S4 canonical failure snapshot | Publisher → S4 `appCheckTransition` đối prior artifact, cùng canonical ID chuyển `success → failure`; revoke tombstone là ledger ID riêng. | **PASS** · S3 revoke, `observe` / `S4 app`. |
| S4 PR state | S4 PR readback ghi `CLEAN → BLOCKED` trên cùng fixture SHA sau revoke. | **PASS** · S3 approve và S3 revoke, `observe` / `S4 app`. |
| Expiry signal | Invalidator + S4 readback → deadline/reason, generation và canonical ID; ledger chưa có revoke mới. | **OPEN** · DEV CI/Owner, S4 App. **BLOCKED** chờ live expiry observation. |
| `newest-failed` signal | S4 readback → lưu cả hai check IDs, App/context, exact SHA, highest-ID failure và observed branch protection verdict. | **OPEN** · DEV CI/Owner, S4 App. **BLOCKED** chờ live `newest-failed` observation riêng. |
| Replacement request signal | Controller/publisher ops journal → request mới, generation, fence stale completion và truy xuất receipt cũ theo request. | **OPEN** · DEV CI + V2-023, combined rehearsal; thiếu linkage từ material replan. |

## Issue 4 E2E

**`#4:Universal Definition of Done / 1.05`** · [Nguồn AC](../ac-register.json#L1168)

| Nghĩa vụ nguồn | Caller → observable | Kết quả |
| --- | --- | --- |
| Contract W1 · version, scope và lineage | [W1 seeded wire round trips](../../test/contracts/wire.test.ts#L24) gọi schema `parse/safeParse`: round-trip đầy đủ, deny version thiếu/sai, foreign parent và dữ liệu private trong event. | **PASS** · V2 TAP W1, contract. |
| Contract W2 · lifecycle và recovery | [W2 lifecycle and recovery](../../test/contracts/wire.test.ts#L104) gọi lifecycle/recovery guards: invalid edge, stop hoặc recovery thiếu proof bị từ chối. | **PASS** · V2 TAP W2, contract. |
| Contract W3 · legacy compatibility | [W3 scrubbed V1 approval vectors](../../test/contracts/wire.test.ts#L123) gọi `legacyRuntimeDigest`, `verifyImportedApproval`, `importDisposition`: digest/actor/bytes/findings giữ đúng, equivalence sai chỉ giữ history. | **PASS** · V2 TAP W3, contract. |
| Contract W4 · handoff scope | [W4 handoff](../../test/contracts/wire.test.ts#L154) gọi `receiveHandoff`/`reassignHandoff`: đúng recipient và epoch mới được nhận, giữ nguyên câu hỏi. | **PASS** · V2 TAP W4, contract. |
| Contract A1 · trusted ingress | [A1 trusted ingress](../../test/contracts/admission.test.ts#L16) gọi `createTrustedAdapter`, `requireContext`, `requireCallback`: từ chối foreign principal/scope, callback sai Goal/product/epoch hoặc hết hạn. | **PASS** · V2 TAP A1, contract. |
| Contract A2 · model ownership và evidence | [A2 model output](../../test/contracts/admission.test.ts#L52) gọi `validateReasoningOutput`: deny model-set scope, stale evidence và artifact ngoài grant. | **PASS** · V2 TAP A2, contract. |
| Contract A3 · approval và effect | [A3 current Owner decision](../../test/contracts/admission.test.ts#L76) gọi `recordOwnerDecision`/`requireEffect`: deny forged Owner/manifest, sai args/revision, stale lease hoặc grant. | **PASS** · V2 TAP A3, contract. |
| Contract A4 · delegated grant | [A4 live grants](../../test/contracts/admission.test.ts#L169) gọi `requireDelegation` và `requireGrant` để từ chối widened/revoked grant và unavailable revoke authority. | **PASS** · V2 TAP A4, contract. |
| Contract A5 · critique/closure | [A5 critique](../../test/contracts/admission.test.ts#L210) gọi `validateCritique` và `transitionFinding` để kiểm actual served family và chỉ cho objector đóng finding. | **PASS** · V2 TAP A5, contract. |
| Contract A6 · replan | [A6 material replan](../../test/contracts/admission.test.ts#L267) gọi `applyReplan`: fence dependent task, giữ findings/approval, material cần replacement approval. | **PASS** · V2 TAP A6, contract. |
| Contract A7 · replay | [A7 contract-level replay](../../test/contracts/admission.test.ts#L299) gọi `recordOwnerDecision`/`requireEffect`: ambiguous remote outcome chặn replay, proven absence giữ logical action/correlation/run/fix round. | **PASS** · V2 TAP A7, contract. |

Inventory [AC1 caller coverage](../contracts.md#ac1-caller-coverage-0102) dùng để lần tới input, parser và test đã có. Các production lane dưới đây cần receipt từ entry tới outcome, kèm exact SHA và từng assertion.

| Production route · nguồn inventory | Caller → assertion còn thiếu | Kết quả · đầu mối / lane |
| --- | --- | --- |
| Telegram transport | Raw delivery → `TelegramReviewGateway.verify` → `telegramReview` → `OwnerReview.respond`, giữ scope và ticket; deny callback stale/wrong tenant. | **OPEN** · #4/#16, authorized bot. **BLOCKED** chờ secret/Owner route. |
| CLI ingress | Installed `gogoGoal` / `scopedGoalCli` → real identity → `GoalIngress.submit`, valid request commit, mismatch bị deny trước command. | **OPEN** · #4/#16, approved CLI route và scoped credential. |
| API ingress | Authenticated request → `PrincipalBroker.resolve` → `GoalIngress.submit/status/redrive`, invalid scope hoặc payload không mutate/signal. | **OPEN** · #4/#6, approved API + DB route. **BLOCKED** chờ host/credential. |
| Temporal worker | Wire start/signals → deployed worker/Activities → command result hoặc fence; invalid snapshot/reply không advance. | **OPEN** · #4/#6, integration Temporal cho production-wired path; **BLOCKED** chờ service lane. |
| OpenRouter | Provider reply thật → `openRouterTurn` → `validateReasoningOutput`; malformed/stale output không checkpoint. | **OPEN** · #4/#7, provider lane. **BLOCKED** chờ route/secret/spend window. |
| Codex CLI | Authenticated Codex transcript → reasoning runner → schema/usage/outcome, rejected payload không checkpoint. | **OPEN** · #4/#7, real Codex lane. **BLOCKED** chờ credential/runner. |
| Claude CLI | Authenticated Claude transcript → reasoning runner → schema/usage/outcome, rejected payload không checkpoint. | **OPEN** · #4/#7, real Claude lane. **BLOCKED** chờ credential/runner. |
| Model critique/planner | Real turn → `assembleCandidates` / `PlanCritic`, served family đúng, foreign evidence không thành finding/accepted plan. | **OPEN** · #4/#9, approved model/review lane. **BLOCKED** chờ real turn. |
| Brain provider / IPC | `createBrainIngress` → worker/broker → native Cognee response → scoped retrieval, bad reply/foreign scope deny. | **OPEN** · #4 + V2-031–035, deployed adapter lane. **BLOCKED** chờ provider và scoped identity. |
| Launcher/operator | Real launcher/supervisor/consumer → wire input và daemon reply → denial hoặc admitted action có receipt. | **OPEN** · #4/#18, isolated host lane. **BLOCKED** chờ Docker/runner. |
| External effect | `Effects.dispatch/reconcile` → production GitHub/tool adapter readback giữ scope, SHA và intent; wrong/stale payload không gửi effect. | **OPEN** · #4/#20, authorized remote lane. **BLOCKED** chờ repo/credential. |
| Delta inventory | Reconcile thêm/đổi caller từ inventory baseline tới `9decafa`; ghi mỗi route còn thiếu đúng entry và exact-job negative/positive assertion. | **OPEN** · DEV #4 + Sol, source reconciliation và consumer receipts. |

## Issue 4 operational signals

**`#4:Universal Definition of Done / 3.02`** · [Nguồn AC](../ac-register.json#L1248)

| Nghĩa vụ nguồn | Caller → observable | Kết quả · đầu mối / lane |
| --- | --- | --- |
| A7 · correlation/replay | [`requireEffect`](../../test/contracts/admission.test.ts#L299) giữ logical action, correlation, run và fix round sau proven absence. | **PASS** · V2 TAP A7, contract-local. |
| W1 · trace schema | [`EventSchema.safeParse`](../../test/contracts/wire.test.ts#L82) deny raw prompt và correlation ngoài giới hạn. | **PASS** · V2 TAP W1, contract-local. |
| U1 · units | [`normalizeCliUsage`, `UsageLedgerRecordSchema`](../../test/contracts/usage.test.ts#L18) giữ reported zero và unknown, từ chối wrong run. | **PASS** · V2 TAP U1, contract-local. |
| U2 · settlement | [`settlementDisposition`](../../test/contracts/usage.test.ts#L79) cần reservation, duplicate/conflict không tạo charge mới. | **PASS** · V2 TAP U2, contract-local. |
| U3 · accounting và Task link | [`UsageLedgerRecordSchema`](../../test/contracts/usage.test.ts#L102) giữ Claude estimate và source, deny sai Task parent hoặc gắn estimate thành billed. | **PASS** · V2 TAP U3, contract-local. |
| Trace producer · decision | [`Commands.execute(record_decision)`](../../test/integration/trace-readback.ts#L150) của PG fixture ghi decision/event, `readTrace` trả projection đúng cùng correlation. | **PASS** · PG `Scoped Goal trace readback` → `#24/1.01 decision and linked events` cho đúng producer này. |
| Trace producer · persisted usage failure | [`Commands.execute(append_usage)`](../../test/integration/trace-readback.ts#L167) ghi reservation/failed settlement, `readTrace` nối đúng invocation/record. | **PASS** · PG `Scoped Goal trace readback` → `#24/1.02 persisted failure and exact usage linkage` cho đúng producer này. |
| Telegram → operational trace | `telegramReview` → persisted decision theo callback/update ID → scoped readback cùng correlation. | **OPEN** · #4/#16 + V2-023. **BLOCKED** chờ bot và credential. |
| CLI → operational trace | `gogoGoal` / `scopedGoalCli` → decision/command event theo argv và principal → scoped readback. | **OPEN** · #4/#16 + V2-023, installed CLI lane. |
| API → operational trace | `GoalIngress.submit/redrive` → persisted event hoặc deny decision theo request/Goal → scoped readback. | **OPEN** · #4/#6 + V2-023. **BLOCKED** chờ authorized API. |
| Temporal → operational trace | Worker Activity → persisted execution/fence theo Activity/run ID → scoped readback. | **OPEN** · #4/#6 + V2-023, service lane. |
| OpenRouter → operational trace | `openRouterTurn` → provider request/served model/outcome nối cùng invocation tới usage/event. | **OPEN** · #4/#7 + V2-023. **BLOCKED** chờ provider/spend window. |
| Codex CLI → operational trace | Runner → Codex turn/transcript outcome → persisted usage/event của đúng invocation. | **OPEN** · #4/#7 + V2-023. **BLOCKED** chờ real Codex route. |
| Claude CLI → operational trace | Runner → Claude result/transcript outcome → persisted usage/event, giữ source và estimate. | **OPEN** · #4/#7 + V2-023. **BLOCKED** chờ real Claude route. |
| Model critique/planner → operational trace | `assembleCandidates` / `PlanCritic` → persisted critique/decision theo served family và plan digest → scoped readback. | **OPEN** · #4/#9 + V2-023, model/review lane. |
| Brain → operational trace | Brain ingress/broker → persisted scoped evidence-use/denial theo route/credential generation → scoped readback. | **OPEN** · #4 + V2-023/V2-031–035. **BLOCKED** chờ deployed provider. |
| Launcher → operational trace | Launcher/supervisor → persisted lease/start/stop outcome theo worker/fence token → scoped readback. | **OPEN** · #4/#18 + V2-023. **BLOCKED** chờ Docker/host lane. |
| Effect → operational trace | `Effects.dispatch/reconcile` → persisted delivery attempt/receipt theo effect ID và exact SHA → scoped readback. | **OPEN** · #4/#20 + V2-023. **BLOCKED** chờ remote route. |
| Operational export/alerts | Producer đã nối → OpenTelemetry/Sentry hoặc alert/report nhận đúng scoped IDs, scrubbed labels, durable watermark và recovery. | **OPEN** · #4 + V2-023. **BLOCKED** chờ exporter, credential và approved window. |

## Issue 5 E2E

**`#5:Universal Definition of Done / 1.05`** · [Nguồn AC](../ac-register.json#L1654)

| Nghĩa vụ nguồn | Caller → observable | Kết quả · đầu mối / lane |
| --- | --- | --- |
| #5 TB1.02/TB2.01 · cross-tenant denial | [`BrainQueries.documents/export` → `PolicyGate` → `PrincipalBroker`](../../test/integration/postgres.test.ts#L5674): B → GoGo, Company → Personal, GoGo → B đọc bị deny; denied export không emit; direct SQL role non-owner chỉ thấy row và digest của mình. | **PASS** · PG TAP 6 `CrossTenantDocumentPolicyDenialAndDirectRLS`. |
| #5 AC1.01–1.03 · restart/dedupe/order | [`Commands.execute` → `deliverNext`](../../test/integration/postgres.test.ts#L1984): recreate pool/broker, retry trả event đã commit, approvals/reservation mỗi loại một row; outbox `[1,1,2,3,4,5]`, lần lặp dùng cùng event ID. | **PASS** · PG TAP 27 `LostReplyRestartDuplicateCommandAndOrderedOutbox`. |
| #5 AC2.04 · durable replan | [`PolicyCommands.execute`](../../test/integration/postgres.test.ts#L3342): fence/head/epoch persisted, deny prior approval, giữ approval/findings và receipt cũ. | **PASS** · PG TAP 71 `MaterialReplanPersistsTaskFenceAndKeepsPriorEvidence`. |
| #5 TB1.05 · restore-before-tombstone | [`Recovery.apply/restore` → `BrainQueries.documents`](../../test/integration/postgres.test.ts#L4990): journal unavailable hoặc restore dở giữ gate fail-closed; sau replay head sequence `3`, tài liệu revoked vẫn không đọc được. | **PASS** · PG TAP 105 `RestoreBeforeTombstoneStillDenies`. |
| #5 TB2.01–2.02 · copied GoGo API | API/consumer thật đọc isolated GoGo copy; B → GoGo deny, GoGo đọc đúng scope/digest. | **OPEN** · #5/V2-035, PG + authenticated API lane. **BLOCKED** thu real API/state chờ scoped data và access được cấp. |
| #5 TB2.01–2.02 · copied GoGo query | Production `BrainQueries` trên copy → own/cross-scope read/export và receipt theo copied manifest. | **OPEN** · #5/V2-035, isolated PG exact-head lane. |
| #5 TB2.01–2.02 · copied GoGo DB | Direct SQL role non-owner trên cùng copy → đúng tập scoped keys/count/digest dưới forced RLS. | **OPEN** · #5/V2-035, isolated PG exact-head lane. |
| #5 AC2.01 · `V1/src/core.js/05` | Restore copied V1 run index → giữ Task/run state và verification metadata, so counts/digests, reject partial write. | **OPEN** · #5/V2-035, isolated copied-state parity lane. |
| #5 TB2.02 · workspace mapping | Importer → GoGo workspace/root mapping, đúng Goal/plan/approval/usage/document/outbox và source digest. | **OPEN** · #5/V2-035, authorized copied-state fixture lane. |
| #5 TB2.03 · copied rollback | Trên isolated copy, bỏ candidate, mở connection mới vào original, so tập khóa/count/canonical digest, receipt sequence và scope trước/sau. PG TAP 105 kiểm approval count và plan digest ở original của fixture. | **OPEN** · #5/V2-035, isolated PG lane cần receipt đối soát đầy đủ. |
| #5 TB2.04 · production migration/rollback · gate `M` | Reviewed production migration và rollback → đối soát scoped counts và hashes giữa baseline, sau migration và sau rollback. | **OPEN** · #5/V2-035/Ops. **BLOCKED** thu production receipt chờ Owner window và data custody. |
| #5 TB1.05 · downstream propagation | Tombstone/retention → query/export đối từng derived store qua ingest/index/retrieval/cache/artifact; ghi denied target và journal watermark. PG TAP 105 kiểm zero visible chunks/memory versions/artifacts/checkpoints và không emit revoked document trong fixture. | **OPEN** · #5 + V2-031–035, authorized downstream lane. **BLOCKED** phần external stores chờ route/credentials. |

## Issue 5 operational signals

**`#5:Universal Definition of Done / 3.02`** · [Nguồn AC](../ac-register.json#L1729)

| Nghĩa vụ nguồn | Caller → observable | Kết quả · đầu mối / lane |
| --- | --- | --- |
| Policy denial · `decisionId` | [`BrainQueries`](../../test/integration/postgres.test.ts#L5715) → `PolicyDenied.decisionId` → đúng persisted deny receipt theo operation. | **PASS** · PG TAP 6 `CrossTenantDocumentPolicyDenialAndDirectRLS`. |
| Audit và outbox order | [`Commands.execute` → `deliverNext`](../../test/integration/postgres.test.ts#L1984) → stable event ID khi lost ACK; audit sequence `1…5` cùng correlation `copy-trace`. | **PASS** · PG TAP 27 `LostReplyRestartDuplicateCommandAndOrderedOutbox`. |
| Replan durable signal | [`PolicyCommands.execute`](../../test/integration/postgres.test.ts#L3417) → task fence, scope epoch và readback của old policy receipt. | **PASS** · PG TAP 71 `MaterialReplanPersistsTaskFenceAndKeepsPriorEvidence`. |
| Restore gate/watermark | [`Recovery.restore`](../../test/integration/postgres.test.ts#L4990) → interrupted replay/thiếu key giữ read gate đóng, replay xong đối sequence `3` và denial. | **PASS** · PG TAP 105 `RestoreBeforeTombstoneStillDenies` cho DB fixture. |
| #183 / #24/1.01 · decision + linked events | [`traceReadbackCases`](../../test/integration/trace-readback.ts#L190) → command create/publish/approve → read trace đúng Goal/correlation/sequence và decision, scrub canary. | **PASS** · PG `Scoped Goal trace readback` → `#24/1.01 decision and linked events`. |
| #183 / #24/1.02 · persisted failure + exact usage | [`traceReadbackCases`](../../test/integration/trace-readback.ts#L198) → persisted reservation/settlement → đúng record ID và invocation, failure `timeout`, không kéo invocation khác. | **PASS** · PG `Scoped Goal trace readback` → `#24/1.02 persisted failure and exact usage linkage`. |
| #183 / #24/1.03 · partial/denied trace | [`traceReadbackCases`](../../test/integration/trace-readback.ts#L207) → Owner/auditor projection theo quyền, environment sai và foreign Goal/product bị chặn. | **PASS** · PG `Scoped Goal trace readback` → `#24/1.03 partial and denied traces`. |
| Export signal | Brain export/recovery producer → collector có đúng denied/export failure, scope, correlation, durable watermark và payload đã scrub. | **OPEN** · #5 + V2-023, authorized collector lane. **BLOCKED** chờ exporter/secret. |
| Alert signal | Outbox backlog, deny journal unavailable hoặc restore gate → alert fire + resolve đúng scope và runbook action. | **OPEN** · #5 + V2-023/Ops. **BLOCKED** chờ monitoring route và operator window. |
| Operational recovery | Backup/restore hoặc exporter outage → đo watermark, gap/lag và safe reopen, nối receipt của operator tới recovery. | **OPEN** · #5 + V2-023/Ops. **BLOCKED** chờ authorized recovery lane. |
| Downstream tombstone signal | Journal sequence → per-store consumer receipt/readback xác nhận query/export đã deny hoặc giữ pending có lý do. | **OPEN** · #5 + V2-031–035/V2-023, integration lanes; thiếu propagation receipt. |

## Regression qua caller đã có

- **#176 offline RED/GREEN.** Candidate `d1f7a5da1fe975451f13849c11303eb1de6a7834`, base `da76b10c056d195e9b62134af4975ee3811bb496`. Probe PGlite 17.5/pgvector gọi cùng `crossTenantDocumentCase`. Legacy broker: Product B → GoGo nhận `[]`, 0 deny receipt, exit 1. Production broker: `PolicyDenied`, `decisionId` khớp receipt, 3 read denials và 1 export denial, exit 0. [Receipt](g1-5/receipt.md) · [TAP RED](g1-5/before.tap) · [TAP GREEN](g1-5/after.tap).
- **#176 PostgreSQL CI.** Tested SHA `3a4b375c245b7330560f616478059d56caa2c9c5`, run `46045500894`, job `integration-postgres` `140663849393`, `ok 6 - CrossTenantDocumentPolicyDenialAndDirectRLS`. [Job](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46045500894/job/140663849393).
- **#183 RED/GREEN.** `npm run test:it` → [`postgres.test.ts` gọi và await `traceReadbackCases`](../../test/integration/postgres.test.ts#L1230). Bản trước thiếu đăng ký suite. Sau khi đăng ký, cả ba subtest #24/1.01–1.03 đỏ với reader cũ, xanh với reader mới trong receipt PostgreSQL nhúng. Fix đăng ký tại `f41c9fdcf76db66d78ec4e2ab0f8386f26805f87`. Receipt PG tại `9decafa` dẫn ba subtest ở trên. [PR #183](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/pull/183) · [Fix đăng ký suite](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/commit/f41c9fdcf76db66d78ec4e2ab0f8386f26805f87).

## Bàn giao AC register

DEV gắn nguyên ID trong từng mục tới anchor bên dưới, giữ wording và gate `core`. Chỉ nâng trạng thái từng AC core khi đủ receipt cho mọi dòng con thuộc gate core áp dụng theo revision và lane. TB2.04 theo gate `M`. G1 giữ **OPEN**.

| Issue | `/1.05` | `/3.02` |
| --- | --- | --- |
| #2 | [E2E](#issue-2-e2e) | [Operational signals](#issue-2-operational-signals) |
| #3 | [E2E](#issue-3-e2e) | [Operational signals](#issue-3-operational-signals) |
| #4 | [E2E](#issue-4-e2e) | [Operational signals](#issue-4-operational-signals) |
| #5 | [E2E](#issue-5-e2e) | [Operational signals](#issue-5-operational-signals) |
