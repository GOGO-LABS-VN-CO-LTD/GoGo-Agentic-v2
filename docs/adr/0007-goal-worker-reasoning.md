# ADR 0007 · Goal worker reasoning composition

Trạng thái **Proposed** · Phạm vi #6 và #7 · Base `394bb8c`

## Bối cảnh

[`createProductionReasoning`](../../src/reasoning/root.ts#L56) dựng reasoning Activity.
[`createGoalWorker`](../../src/temporal/worker.ts#L27) đăng ký Activity trên reasoning task queue.
Base có cả hai factory nhưng thiếu process entry nối chúng. Temporal giữ lifecycle của Goal.
Reasoning và provider I/O chạy trong Activity, ngoài deterministic workflow.

Caller có thể tự dựng reasoning Activity hoặc dùng production root. Chọn production root
để mọi turn áp dụng cùng Brain gate và ghi audit bền vững.

## Quyết định

Process entry `src/entry/reasoning-worker.ts` do `worker-entry` triển khai. Đây là đường dẫn
[guard C1](../../test/brain/closed-ports-imports.test.ts#L19) cho phép import closed ports.
Entry dựng các dependency thật và gọi:

```ts
const worker = await createGoalWorker(config, await createProductionReasoning(reasoningConfig));
```

Hoàn tất validation C1 và đợi reasoning khởi tạo trước khi gọi `Worker.create`. Thiếu bất kỳ
port bắt buộc nào hoặc khởi tạo thất bại thì process thoát lỗi trước poll đầu tiên.
Chỉ gọi `runGoalWorkers` sau khi tạo worker thành công.

| Binding | Nguồn và hành vi |
| --- | --- |
| `executions` | [`createBrainExecutions`](../../src/brain/executions.ts#L75) xác thực Activity hiện hành qua `PrincipalBroker` trên channel `worker`, đối chiếu workflow, Goal và participant được phân công. |
| `policy` | [`createBrainAuthority`](../../src/brain/authority.ts#L41) gọi `PolicyGate` với `evidence.read` trên Brain, ghi read receipt theo correlation ID khi mint và reauthorize. Deny dừng trước provider I/O. Nếu registrations từ chối trong transaction của allow, allow receipt rollback cùng transaction. |
| `snapshots` | [`PostgresBrainSnapshots`](../../src/persistence/brain-snapshots.ts#L99) đọc partition đã đóng băng và provenance đã lưu cho turn. Brain-derived ref thiếu snapshot bao phủ thì dừng. Origin thiếu, bị ẩn hoặc lệch digest mặc định là Brain-derived. |
| `routes`, `credentials` | Trong cửa sổ C1, [`providerNotBound`](../../src/brain/closed-ports.ts#L37) trả `[]` cho routes và từ chối credentials với `brain_provider_not_bound`. |
| `registrations` | Truyền port từ chối của C1 vào `createBrainAuthority`. [`BrainPorts`](../../src/reasoning/root.ts#L19) giữ đúng năm port: executions, policy, snapshots, credentials, routes. |
| `collector`, audit | Cấp [`ContextCollector`](../../src/context/collection.ts#L103) thật. Production root dựng [`PostgresBrainAudit`](../../src/persistence/brain-audit.ts#L32) từ `reasoning.broker` và `reasoning.store.context`. Audit phải ghi thành công trước khi dùng kết quả turn. |

C1 yêu cầu `V2_PILOT_C1_NOT_AFTER` dạng `YYYY-MM-DD`, tính hết ngày theo UTC, không có default.
Thiếu, sai ngày hoặc hết hạn thì startup trả `closed_ports_window_expired`. Cả ba port C1
kiểm lại hạn mỗi lần gọi. Entry phải giữ trần ngày **31/12/2026 UTC**. C1 kết thúc sớm hơn
nếu S1 kết thúc hoặc có route G8 thật, tùy mốc đến trước.

Chỉ [turn `none`](../../src/brain/activity.ts#L115) có snapshot rỗng và tất cả evidence refs
có provenance `direct` khớp digest được đi tiếp. Cấm `NO_BRAIN`, hạ Brain-derived thành
`direct` hoặc fallback sang model khi Brain gate từ chối. C1 phục vụ kiểm thử fail-closed trong
DEV và không cấp bằng chứng mở S1.

## Kiểm chứng và AC

**FAIL-before tại startup.** Trên `394bb8c`, chạy `node --import tsx src/entry/reasoning-worker.ts`
bằng Node 22.22.2 trả exit 1 và `ERR_MODULE_NOT_FOUND` cho chính entry trên. Process dừng
trước khi có thể nhận Goal direct-only. Đây là kết quả thử khởi động ở đường dẫn guard chỉ định.
Receipt chạy Goal qua production caller còn thiếu vì caller chưa tồn tại.

**PASS-after cần CI của `worker-entry`.** Chạy lại cùng ca Goal direct-only qua production entry
sau wiring, trên CI của đúng head sau push. Dùng Temporal server, worker process, PostgreSQL,
app role và forced RLS thật. Chỉ stub model tại provider boundary để kiểm wiring.

1. Gửi Goal direct-only qua đường vào bình thường. Cho worker crash sau khi có checkpoint bền
   vững, rồi khởi động worker thay thế qua cùng entry.
2. Đối chiếu Temporal history và dữ liệu đọc lại bằng app role. Cùng Goal tiếp tục từ đúng
   checkpoint, giữ citation và evidence refs, không nhân đôi invocation hoặc settlement.
   Từ Temporal history và trace tại provider boundary, xác định ít nhất một Activity attempt
   đã gọi model cho Goal direct-only. Sau restart, đọc `v2.brain_turn_records` bằng app role.
   Với mỗi attempt đã gọi model trước hoặc sau restart, phải có đúng một row khớp `scope_id`,
   `goal_id`, `workflow_id`, `run_id`, `activity_id`, `attempt`, `participant_id` và
   `delivery_attempt_id` của Goal đang test, với `outcome = 'none'`.
3. Gửi Goal khác qua cùng production entry với C1 còn hạn và đủ port. Dùng một Brain-derived ref
   có provenance `brain_retrieval` đã lưu nhưng thiếu snapshot bao phủ. Đọc audit của đúng Goal
   và Activity như bước 2, xác nhận `context_recovery_required` với `body.reason = 'invalid'`.
   Turn phải dừng trước khi gọi model. Counter tại provider boundary phải ghi 0 lần gọi model
   cho Goal này.
4. Chạy lại qua cùng entry với C1 hết hạn hoặc thiếu port bắt buộc. Process phải thoát lỗi
   trước poll đầu tiên. Lưu SHA, exit reason và bằng chứng trên reasoning task queue.

| AC · Acceptance criteria · gate core | Receipt còn thiếu |
| --- | --- |
| [#6/1.02](../ac-register.md#L445) · Khôi phục đúng Goal sau worker crash | `worker-entry` · Temporal history và restart trace của cùng Goal. |
| [#7/1.01](../ac-register.md#L566) · Route, handoff recipient và epoch rõ ràng | `handoff-bind` · Trace bounded Activity ghi route, recipient và epoch sau reassign. |
| [#7/1.02](../ac-register.md#L567) · Lưu checkpoint và evidence refs | `worker-entry` · PostgreSQL readback sau restart, kèm citation, invocation và settlement. |
| [#7/2.03](../ac-register.md#L578) · Từ chối context cũ hoặc không an toàn tại component boundary | `handoff-bind` · Sau reassign A → B và restart, A gửi đúng epoch mới vẫn bị `stale_handoff_recipient`, B được nhận đúng một lần. |

DEV bổ sung ADR này làm design reference khi gom register. Giữ cả bốn AC mở đến khi có
receipt CI đúng head. Log fixture không dùng làm bằng chứng production.

## Triển khai và rollback

`worker-entry` sở hữu process entry và test restart. `handoff-bind` sở hữu test recipient/epoch.
Khi hết hạn hoặc mất điều kiện C1, dừng reasoning worker và giữ Goal/checkpoint để khôi phục
qua composition đủ điều kiện. Khi G8 bind route thật, bỏ closed ports C1 và dùng các port G8
được duyệt. Real-route Q4, credential/secret, Docker local, proof và sign-off cần Owner,
hiện **BLOCKED**.
