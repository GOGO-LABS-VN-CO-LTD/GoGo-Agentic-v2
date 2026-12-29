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

Process entry `src/entry/reasoning-worker.ts` do `worker-entry` triển khai. Từ #576 (Owner 2026-12-25)
đây là file duy nhất ngoài adapter được một static named import `createCogneeBrainRoutes` từ
`../brain/adapters/cognee.ts` ([guard](../../tools/check-brain-boundary.ts),
[pin](../../test/brain/entry-brain-routes-import.test.ts)). Dynamic import, re-export, raw transport và mọi caller
khác vẫn bị cấm. Entry dựng các dependency thật và gọi:

```ts
const worker = await createGoalWorker(config, await createProductionReasoning(reasoningConfig));
```

Hoàn tất validation G8 và đợi reasoning khởi tạo trước khi gọi `Worker.create`. Thiếu bất kỳ
port bắt buộc nào hoặc khởi tạo thất bại thì process thoát lỗi trước poll đầu tiên.
Chỉ gọi `runGoalWorkers` sau khi tạo worker thành công.

| Binding | Nguồn và hành vi |
| --- | --- |
| `executions` | [`createBrainExecutions`](../../src/brain/executions.ts#L75) xác thực Activity hiện hành qua `PrincipalBroker` trên channel `worker`, đối chiếu workflow, Goal và participant được phân công. |
| `policy` | [`createBrainAuthority`](../../src/brain/authority.ts#L41) gọi `PolicyGate` với `evidence.read` trên Brain, ghi read receipt theo correlation ID khi mint và reauthorize. Deny dừng trước provider I/O. Nếu registrations từ chối trong transaction của allow, allow receipt rollback cùng transaction. |
| `snapshots` | [`PostgresBrainSnapshots`](../../src/persistence/brain-snapshots.ts#L99) đọc partition đã đóng băng và provenance đã lưu cho turn. Brain-derived ref thiếu snapshot bao phủ thì dừng. Origin thiếu, bị ẩn hoặc lệch digest mặc định là Brain-derived. |
| `routes` | [`createCogneeBrainRoutes`](../../src/brain/adapters/cognee.ts) với route pins, image digest và audience của deployment, qua [`createBrainIngressClient`](../../src/brain/ingress-ipc-client.ts) (mTLS IPC). Pin lỗi thì startup trả `brain_route_pin_invalid`. |
| `credentials` | [`createBrainCredentialProvider`](../../src/brain/issuance.ts) trên [`createBrainBrokerClient`](../../src/brain/broker-ipc-client.ts): read ticket đổi lấy JWT và handle qua broker. Worker không giữ password hay JWT ngoài một turn. |
| `registrations` | `createBrainAuthority` dùng reader mặc định [`readBrainRegistrations`](../../src/brain/registrations.ts) và inventory digest đọc từ inventory pin. [`BrainPorts`](../../src/reasoning/root.ts#L19) giữ đúng năm port: executions, policy, snapshots, credentials, routes. |
| `collector`, audit | Cấp [`ContextCollector`](../../src/context/collection.ts#L103) thật. Production root dựng [`PostgresBrainAudit`](../../src/persistence/brain-audit.ts#L32) từ `reasoning.broker` và `reasoning.store.context`. Audit phải ghi thành công trước khi dùng kết quả turn. |

C1 (closed ports, hạn 31/12/2026) đã bỏ ở #576; không còn biến ngày. Preload tin cậy cấp
`deployment.brain` ([`ReasoningWorkerBrain`](../../src/entry/reasoning-worker-brain.ts)). Trước pool, đọc env
Temporal hay poll, [`verifiedBrainConfig`](../../src/entry/reasoning-worker-brain.ts) từ chối với đúng một lý do:
`reasoning_worker_brain_config_required`, `brain_credential_binding_required` (thiếu broker pin),
`brain_ingress_binding_required`, `brain_route_pin_required` (không có pin khớp image và audience),
`brain_route_pin_unusable` (mọi pin khớp đã hết hạn hoặc endpoint không phải https origin; dispatch vẫn kiểm lại hạn),
`brain_<broker|ingress>_ca_invalid` (sai fingerprint hoặc CA ngoài hạn), `_uri_required`, `_socket_invalid`,
`_client_uri_required`, `_client_identity_invalid` (cert không do CA pin cấp, thiếu clientAuth, URI SAN không đúng bằng
`clientUri` của binding, key không khớp, hết hạn), `brain_inventory_pin_unavailable`,
`brain_inventory_environment_mismatch`. Lỗi không kèm cause nên không lộ key, password hay JWT.
Inventory pin không nằm trong `deployment.brain`: entry chỉ đọc `/etc/gogo/brain/inventory-pin.json` với kiểm tra
owner/mode của root; test worker-entry đổi module đọc pin bằng resolve hook trong process con, ngoài `src`.
Doctor kiểm custody qua broker chưa có: broker IPC chỉ có opcode đổi ticket, chưa có probe custody.

TGP-P1b I6d slice 5 (#574): profile Telegram production chạy reasoning thành process riêng,
`node --import telegram-reasoning-preload.js reasoning-worker.js`. Preload nạp cùng deployment đã commission, so môi
trường, Product, role policy, địa chỉ và namespace Temporal, reasoning build ID với config, rồi cấu hình worker bằng
đúng `deployment.reasoning` (kể cả `brain`); vì vậy các kiểm tra ở trên, inventory pin gồm cả, chạy trước pool và poll.
Entry Telegram chỉ còn control worker, không giữ Brain port. Bước claimed planning (synthesis và từng critic slot) đi
qua đúng Brain gate và audit của reasoning Activity (`createProductionReasoningRuntime`) trước khi start hay dispatch:
chỉ `none` đã ghi audit mới đi tiếp; ghi audit lỗi là retry, Brain evidence khác là park `claimed_brain_evidence`.

I6d slice 5b-1 (#574): một config công khai, hai loader. Module release export loader control (default, cần `https`,
`control`) và loader `reasoning` (cần `plannerDispatch`, `receipts`, `criticDispatch`, `attester`, `claimedPlanning`,
`observation`, `reasoning`); thiếu port nào thì từ chối `telegram_production_port_required:<port>` trước khi adapter
nào chạy. Bản release chưa có factory control và ba factory reasoning cuối, nên cả hai process đều dừng ở loader. Config
có mục `reasoning` strict: định danh worker, tham chiếu secret (credential, DSN, khoá Brain client, khoá artifact theo
mục đích), URI peer, socket, route pin, runtime, launcher; mọi file nằm dưới custody root riêng của UID reasoning (cùng
claimed IPC pin). Preload reasoning đọc custody đó bằng reader file host (0600, thư mục 0700, đúng UID, không link);
DSN cho pool là DSN đọc từ custody (F-03 chuyển về đây), DSN trong env bị từ chối `telegram_reasoning_database_binding`.
Sau F-02, entry chạy readiness của Telegram: khoá ngoài tầm đọc, `worker:service` đúng worker reasoning đã commission,
membership và manifest đã ký tên worker đó. Control doctor không đọc gì của reasoning nữa, chỉ đòi mục `claimedIpc` và
`reasoning` có trong config, và manifest phải ghi đúng worker reasoning; `serve` từ chối
`telegram_production_reasoning_unready` sau doctor vì chưa có kênh báo readiness của reasoning; không còn export nào dẫn
vào vòng serve. Sau review 5b-1: config công khai phải thuộc root (file thuộc UID service bị từ chối ở cả hai loader);
mỗi capability có một khoá riêng (`store` seal+open, `goalArtifacts` và `observation` chỉ seal, `snapshot` chỉ open),
file khoá là base64 của đúng 32 byte, đọc lại ở mỗi lần dùng qua `reasoningArtifactCapability`; pin Brain đọc từ custody
được kiểm bằng chính validator G8 của entry nên giữ nguyên mã `brain_*`. Factory `reasoning` không trả `brain`,
`workerCredential`, `journal`, `database`, `readiness`: installation sở hữu các trường đó.

Chỉ [turn `none`](../../src/brain/activity.ts#L115) có snapshot rỗng và tất cả evidence refs
có provenance `direct` khớp digest được đi tiếp. Cấm `NO_BRAIN`, hạ Brain-derived thành
`direct` hoặc fallback sang model khi Brain gate từ chối. Search thật vẫn theo
[ADR 0006](0006-brain-dispatch-transport.md): `refuse-to-arm` tới khi có bằng chứng F-05 và Owner duyệt arm.
Cổng cụ thể ở phía receiver: [`listenBrainIngress`](../../src/brain/ingress-ipc-server.ts) không có `search` thì từ
chối opcode search (`denied`); `src` chưa có `prepare` (sender tới Cognee) và `DispatchClock` mà
[`createBrainIngress`](../../src/brain/ingress.ts) cần, cũng chưa có process entry nào dựng listener. Worker đã nối client
thật nhưng một search Brain-derived vẫn kết thúc `denied`/`unavailable`, không tới Cognee.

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
3. Gửi Goal khác qua cùng production entry với cấu hình G8 hợp lệ và đủ port. Dùng một Brain-derived ref
   có provenance `brain_retrieval` đã lưu nhưng thiếu snapshot bao phủ. Đọc audit của đúng Goal
   và Activity như bước 2, xác nhận `context_recovery_required` với `body.reason = 'invalid'`.
   Turn phải dừng trước khi gọi model. Counter tại provider boundary phải ghi 0 lần gọi model
   cho Goal này.
4. Chạy lại qua cùng entry khi thiếu Brain config, thiếu credential binding hoặc thiếu port bắt buộc. Process phải thoát lỗi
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
Mất điều kiện G8 (pin, inventory, client identity) thì reasoning worker không khởi động; giữ Goal/checkpoint
để khôi phục khi cấu hình đủ. Rollback #576 là revert commit: C1 không quay lại vì đã hết hạn 31/12/2026 và
Owner không gia hạn. Arm search thật (F-05, receiver D2b-2), credential/secret production và sign-off cần Owner,
hiện **BLOCKED**.
