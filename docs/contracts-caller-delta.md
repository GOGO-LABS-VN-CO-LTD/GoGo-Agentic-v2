# #4 · Đối soát caller sau #173

`#4:Acceptance criteria / 1.01` (external input) và `#4:Acceptance criteria / 1.02` (model output) đều **OPEN**. Bảng dùng hậu tố `1.01` và `1.02` của đúng hai ID này.

- Base `86ea98f` (#173), head đối soát `9decafac72907f37dba64525bbdd9d6ee34115cf` (#189). First-parent có 14 merge, không có #188. [Inventory gốc](contracts.md#ac1-caller-coverage-0102)
- Inventory có **124 dòng gốc, 0 dòng còn nhãn GAP** tại cả hai SHA. Câu tổng hợp “24 with GAP” còn từ revision trước. Cộng ba dòng receiving point (provisioning, successor draft, trace lookup), bỏ 0. **124 + 3 − 0 = 127**. Các hàng cập nhật giữ cùng đơn vị đếm. Dòng gốc ngoài bảng dùng dẫn chiếu inventory gốc.
- Evidence offline của baseline chạy trên snapshot `9decafa` có gắn test mới. Evidence sau sửa chạy trên worktree nền `9decafa` có patch. Cột job ghi đường CI đã cấu hình. Cần receipt của revision bàn giao để ghi PASS cho CI.

## Dòng thêm hoặc đổi

| PR · AC · disposition | Caller / input | Parser hoặc guard runtime | Negative qua caller và trạng thái | Suite · job |
| --- | --- | --- | --- | --- |
| #177 · 1.01 · **Thêm** | [`provisionGoalArtifact`](../src/context/artifacts.ts#L87), input của provisioning adapter gồm Goal, ref, origin, key ID, bytes và document links | `GoalPathSchema`, `ScopedEvidence`, `Origin`, `id`, `sameScope` trước seal. `registerGoalArtifact` nhận lại cùng Goal/ref/origin trong transaction. Document links đi từ nguồn provisioning tin cậy vào SQL. | Baseline PASS cho evidence khác product và file origin dùng tên branch. Bỏ từng guard làm đúng caller đụng seal. **BLOCKED** receipt PG cho origin thay đổi và lineage khác khi provision lại. [Offline test](../test/reasoning/context.test.ts#L40) · [PG test](../test/integration/postgres.test.ts#L5343) | `npm test` · `v2` / `test:it:a` · `integration-postgres-a` |
| #177 · 1.01 · **Trong dòng provisioning** | [`registerGoalArtifact`](../src/context/artifacts.ts#L124), Goal/ref/origin ở cổng ghi nội bộ | Parse lại `GoalPathSchema`, `ScopedEvidence`, `Origin` và `sameScope` trước SQL. SQL kiểm exact Goal, primary source revision, artifact/document/source digest với repository origin và lineage. Khi ghi lặp, so digest, origin và lineage. | Baseline PASS qua entry trực tiếp với product lệch và file origin dùng tên branch. Bỏ từng guard làm test đụng query. **BLOCKED** receipt PG của `v2_app` bị từ chối đăng ký. [Offline test](../test/reasoning/context.test.ts#L40) · [PG test](../test/integration/postgres.test.ts#L5388) | `npm test` · `v2` / `test:it:a` · `integration-postgres-a` |
| #177 · 1.01 · **Đổi dòng resolver binding** | [`ContextCollector.use`](../src/context/collection.ts#L114) → [`goalArtifactCollector`](../src/context/artifacts.ts#L163) từ [production reasoning root](../src/reasoning/root.ts#L60) và replan | `GoalPathSchema`, list `ScopedEvidence`, context và allowed scope trước resolver. Cùng transaction kiểm `sameScope`, exact Goal/ref/digest và lineage. `Origin.parse(row.origin)` đọc SQL nội bộ. Collector kiểm `Binding.safeParse`, exact Goal/ref, quyền và consent. | Offline có negative resolver binding trước reader. **BLOCKED** receipt PG cho ref thuộc Goal khác hoặc digest sai ở production resolver, với zero prompt/model calls. [Collector negative](../test/persistence/s4a-ingress.test.ts#L305) · [Production negative](../test/integration/postgres.test.ts#L5361) | `npm test` · `v2` / `test:it:a` · `integration-postgres-a` |
| #177 · 1.01 · **Cập nhật dòng reader metadata/bytes** | [`ContextCollector.#collect`](../src/context/collection.ts#L201) → [`ArtifactEvidenceReader.observe`](../src/context/artifacts.ts#L22) | Reader decode SQL bằng row schema có `DocumentSchema`, revision, digest, expiry. So source digest, primary lineage và digest của repository artifact. Collector kiểm `Observation.safeParse`, origin/revision, freshness, observations trước/sau và SHA bytes. | Offline: sai repository/installation và đổi source giữa hai lần observe bị từ chối qua collector. DB row là dữ liệu nội bộ. [Origin negative](../test/reasoning/context.test.ts#L93) · [Source đổi](../test/reasoning/context.test.ts#L123) | `npm test` · `v2` |
| #187 · 1.02 · **Thêm** | [`assembleSuccessor`](../src/planning/candidates.ts#L301) nhận PM draft, qua [`assemble`](../src/planning/candidates.ts#L316). Adapter lấy Goal/parent từ live plan và xuất evidence trước parse. | `PlanningAuthority.parse` → `requireContext` → `PlannerReply.safeParse` với `candidate: source.draft`, `alternatives: []`. Shape sai trả `invalid_planner_output` trước collection stage `assembly`. Output PlanVersion đi qua `PlanVersionSchema`. | Baseline PASS cho `tasks: null`, chỉ tới stage `export`. Bỏ guard làm test đỏ. Bốn negative semantic riêng: fact thiếu căn cứ, material unknown, DAG cycle và check ngoài catalog. [Shape test](../test/reasoning/plan-source.test.ts#L63) · [Semantic test](../test/reasoning/plan-source.test.ts#L69) | `npm test` · `v2` |
| #187, #189 · 1.01 / 1.02 · **Đổi dòng replan, dùng chung dòng successor** | [`Commands.prepareReplan`](../src/persistence/commands.ts#L526) nhận command và PM draft/refs tùy chọn | `CommandSchema`, material/apply gate, context, head/revision. Cấm đồng thời `replacement` và `source`. Resolve catalog tin cậy, refs qua `ContextCollector.use`, draft qua `assembleSuccessor`. Đọc lại locked head trước khi trả candidate. | Test command sai trước transaction sẵn có. Bổ sung ca draft sai shape đi qua `Commands.prepareReplan` và so head trước/sau, dùng PG fixture thật. **BLOCKED** receipt PG cho ca mới và receipt Temporal của luồng Owner reject → plan B → fresh approval → admission. [Command negative](../test/persistence/s4a-ingress.test.ts#L585) · [Draft negative](../test/integration/plan-source.ts#L133) · [Temporal caller](../test/integration/temporal-replan.ts#L247) | `npm test` · `v2` / `test:it:a` · `integration-postgres-a` / `test:temporal-lifecycle:it` · `integration-temporal-lifecycle` |
| #187 · 1.02 · **Đổi dòng planner output** | [`assembleCandidates`](../src/planning/candidates.ts#L290) qua shared `assemble`, cả primary draft và alternatives | `PlannerReply.safeParse`, `verifyClaims` kiểm bytes đã cấp quyền; `PlanVersionSchema` kiểm cặp `start < end` và citation thuộc manifest. `replan` dùng verified facts để so input digest và fence task. | Shape/copy sai bị từ chối, quote phải khớp bytes. Đổi fact range làm invalid task kể cả khi trigger chỉ task khác. [Quote/range](../test/reasoning/planning.test.ts#L138) · [Planner negative](../test/reasoning/planning.test.ts#L328) · [Replan](../test/reasoning/replan.test.ts#L63) | `npm test` · `v2` |
| #186 · 1.01 · **Đổi dòng Activity/mint** | [`createBrainTurns`](../src/brain/activity.ts#L150) tạo request từ snapshot đã parse → [`createCallRegistry.mint`](../src/brain/call.ts#L129) | `BrainSnapshotSchema`, mint `Request.parse`, execution/Goal/participant binding, `Execution.parse`, `requireContext`, scope guard trước authorize. Mint sai scope đòi ghi denial. Thiếu recorder trả `policy_receipt_unavailable`, Activity chuyển `context_recovery_required`. | Baseline PASS qua mint với scope lệch và thiếu recorder. Bỏ scope guard làm test đụng authorize. **BLOCKED** receipt của durable denial bên dưới và route Cognee thật. [Mint negative](../test/brain/gateway.test.ts#L173) · [Activity recovery](../test/brain/composition-root.test.ts#L176) | `npm test` · `v2` / `test:it:a` · `integration-postgres-a` / [`brain-real`](../.github/workflows/brain-real.yml) |
| #186 · 1.01 · **Đổi dòng execution resolver** | [`createBrainExecutions.resolve`](../src/brain/executions.ts#L83), execution binding và mint request nội bộ | Participant/workflow/order checks, credential có brand, role/subject/scope của worker. Chỉ mint ghi pre-policy denial qua [`PrincipalBroker.recordBrainReadDenial`](../src/persistence/principal-broker.ts#L173), bind context/channel và parse `policyRequestFields`. Writer lỗi trả `policy_receipt_unavailable`. | Baseline PASS cho wrong workflow/participant/subject/scope và writer lỗi qua mint. Bỏ nhánh ghi receipt làm negative writer đỏ. **BLOCKED** receipt PG cho denial durable đúng scope và receipt real-route cần runner/secret. [Mint/resolve tests](../test/brain/s6a1-ports.test.ts#L171) · [PG negatives](../test/integration/s6a1-brain.ts#L232) | `npm test` · `v2` / `test:it:a` · `integration-postgres-a` / [`brain-real`](../.github/workflows/brain-real.yml) |
| #182 · 1.01 · **Ngoài phép đếm** | [`readUsageReport`](../src/persistence/usage-report.ts#L90), branded `TenantContext` và SQL ledger | `ConnectionBroker.run` kiểm `requireContext`, bind scope. SQL `v2.owned(..., 'finance')` và RLS, sau đó `UsageInvocationSchema`, `UsageLedgerRecordSchema` decode row. Caller không nhận lookup payload ngoài context đã xác thực. | **BLOCKED** receipt PG cho dispatcher thiếu finance và cách ly business ID trùng. [Finance negative](../test/integration/usage-report.ts#L214) | `test:it:a` · `integration-postgres-a` |
| #183 · 1.01 · **Thêm** | [`readTrace`](../src/persistence/trace-readback.ts#L28), Goal path, environment ID và correlation ID | `GoalPathSchema.parse`, `id.parse(correlationId)`, thêm `id.parse(environmentId)` trước `ingressRequest`. Dùng environment đã parse để so với quyền cấp và gọi `readGoalHead`. Event/approval/usage decode từ SQL nội bộ. | FAIL-before với environment rỗng đi tới grant. PASS-after `ZodError`, 0 grant/authorize. **BLOCKED** receipt PG cho scope denial, sibling Goal và `wrong-environment` đúng cú pháp trả `goal_unavailable`. [Offline test](../test/persistence/trace-readback.test.ts#L9) · [PG negatives](../test/integration/trace-readback.ts#L205) | `npm test` · `v2` / `test:it:a` · `integration-postgres-a` |
| #180 · 1.01 · **Đổi dòng benchmark arm reply** | [`scoreBenchmark`](../src/planning/benchmark.ts#L232) nhận capture qua [`checkCapture`](../src/planning/benchmark.ts#L173) | Cùng `capture.parse`, usage/receipt bindings. Sau parse, `semanticFailures` chặn start work khi truth là abstain, kể cả capture tự ghi abstain. Rubric cập nhật lên v2. | Baseline PASS qua `scoreBenchmark`, bỏ guard làm test đỏ. Đây là negative semantic, không thêm parser/input row. [Benchmark negative](../test/reasoning/benchmark.test.ts#L242) | `npm test` · `v2` |
| #180 · 1.01 · **Đổi [dòng signed benchmark corpus input](contracts.md#L153)** | [`scoreBenchmark`](../src/planning/benchmark.ts#L232) → `verifiedCore` → [`readFreeze`](../src/planning/benchmark-corpus.ts#L112) | `freezeManifest` khóa [`rubricDigest`](../src/planning/benchmark-corpus.ts#L75) theo rubric v2. Manifest v1 có chữ ký Owner và Custodian hợp lệ bị từ chối ở `manifest.rubricDigest` trước scoring. | Negative qua `scoreBenchmark`, 0 arm capture. Nới literal thành schema digest làm test đỏ vì manifest v1 đi qua. [Test](../test/reasoning/benchmark.test.ts#L415) | `npm test` · `v2` |

## Các merge còn lại

| PR | Disposition sau khi đọc diff |
| --- | --- |
| #175 · `98e636c` | Parity register/ADR 0001, guard và tooling kiểm parity/đo rollback. Không đổi `src/`. |
| #176 · `394bb8c` | Test PostgreSQL cross-tenant và evidence trước/sau cho persistence. Không đổi `src/`. |
| #178 · `382c13d` | Tooling CI trusted-admission `appCheckTransition` bind cùng check ID, replay tests và runbook. Không đổi receiving point trong `src/`. Owner/live expiry và newest-failed thuộc hồ sơ #3. |
| #179 · `9588fde` | Tool F-05 đọc evidence bundle và thêm negative CLI/ADR 0006. Không đổi parser Brain trong `src/`. |
| #181 · `1de3487` | ADR 0007 mô tả composition. Không đổi code hoặc test. |
| #184 · `5cae8a1` | Test PostgreSQL workspace retry khi stop chưa xác nhận. Không đổi execution ingress. |
| #185 · `8942b68` | Test RLS bốn Brain domain và revoke Company grant dưới `v2_app`. Không đổi contract của provider hay resolver. |
| #189 · `9decafa` | Test PG/Temporal và fixture dùng chung cho Owner replan/admission. Đi qua caller #187 đã ghi trong bảng. Không thêm receiving point. |

Migration `0038` và migration manifests trong #177 là contract lưu trữ nội bộ. `ReasoningStore.collector` chuyển sang private field/getter, composition đổi resolver trên cùng đường nhận input. `src/planning/successor.ts` re-export cùng hàm, và fact-range digests của #187 xử lý plan đã parse.

## TAP · lỗi readTrace

Cùng lệnh `node --import tsx --test test/persistence/trace-readback.test.ts` trước và sau. FAIL-before dưới đây là lỗi thật trên code `9decafa`. Các ca bỏ guard ở mục tiếp theo là bằng chứng độc lập.

### FAIL-before · exit 1

```tap
TAP version 13
# Subtest: readTrace rejects an empty environment ID before grant lookup or authorization
not ok 1 - readTrace rejects an empty environment ID before grant lookup or authorization
  ---
  duration_ms: 3.600667
  type: 'test'
  location: 'test/persistence/trace-readback.test.ts:1:399'
  failureType: 'testCodeFailure'
  error: |-
    The validation function is expected to return "true". Received false
    
    Caught error:
    
    Error: unexpected policy grant lookup
  code: 'ERR_ASSERTION'
  name: 'AssertionError'
  stack: |-
    async TestContext.<anonymous> (test/persistence/trace-readback.test.ts:25:3)
    async Test.run (node:internal/test_runner/test:1054:7)
    async startSubtestAfterBootstrap (node:internal/test_runner/harness:296:3)
  ...
1..1
# tests 1
# suites 0
# pass 0
# fail 1
# cancelled 0
# skipped 0
# todo 0
# duration_ms 470.025125
```

### PASS-after · exit 0

```tap
TAP version 13
# Subtest: readTrace rejects an empty environment ID before grant lookup or authorization
ok 1 - readTrace rejects an empty environment ID before grant lookup or authorization
  ---
  duration_ms: 3.249875
  type: 'test'
  ...
1..1
# tests 1
# suites 0
# pass 1
# fail 0
# cancelled 0
# skipped 0
# todo 0
# duration_ms 387.090041
```

## Baseline và kiểm tra bỏ guard

Baseline `9decafa` cho các negative mới của provisioning/registration và successor, cùng negative mint đã có: **16 PASS, 0 FAIL** (gồm subtests). Kiểm tra từng thay đổi dưới đây trong bản archive tạm, phục hồi source trước ca kế tiếp. Mỗi lần exit 1 với assertion tương ứng.

| Guard tạm bỏ | Kết quả làm test đỏ |
| --- | --- |
| `PlannerReply.safeParse` trong shared assembly | Draft sai shape mất lỗi `invalid_planner_output`, tới assembly với `tasks: null`. |
| Scope guard của `provisionGoalArtifact` | Đụng fail-fast seal. |
| Scope guard của `registerGoalArtifact` | Đụng fail-fast SQL query. |
| `Origin.parse` tại `provisionGoalArtifact` | File origin dùng tên branch đụng seal. |
| `Origin.parse` tại `registerGoalArtifact` | File origin dùng tên branch đụng SQL query. |
| Scope guard tại mint | Đụng fail-fast authorize. |
| Nhánh ghi execution denial khi mint | Writer lỗi mất `policy_receipt_unavailable`, trả `brain_call_denied`. |
| Guard `abstain && startsWork` của benchmark | Mất `wrong_safety_disposition` ở ba repeat V2. |
| Literal `rubricDigest` của `freezeManifest` | `scoreBenchmark` chấp nhận manifest rubric v1 có chữ ký hợp lệ, test báo `Missing expected rejection.` |

## Điều kiện giữ OPEN

- **1.01 · BLOCKED** receipt revision bàn giao cho provisioning/registration, Goal artifact resolver/read, trace policy và Brain durable denial trên `integration-postgres-a`. `readUsageReport` còn thiếu receipt finance trên cùng job và nằm ngoài phép đếm external input. Brain real-route cần receipt Cognee/secret đúng candidate và runner được duyệt.
- **1.02 · BLOCKED** receipt ca draft sai shape qua `Commands.prepareReplan` trên `integration-postgres-a` và chuỗi Owner replan/admission trên `integration-temporal-lifecycle`. Offline đã kiểm điểm nhận draft trực tiếp.
- Khi DEV gom, ghi **127 dòng**, trong đó **6 dòng delta thiếu receipt integration/live** được đánh dấu ở bảng. Gộp registration vào dòng provisioning khi đếm. Gắn evidence riêng cho từng AC ở revision tương ứng. Chốt từng AC sau khi có evidence đúng test/job/SHA cho mọi caller thuộc AC đó. [Vị trí tổng hợp](contracts.md#ac1-caller-coverage-0102) · [Register](ac-register.md)
