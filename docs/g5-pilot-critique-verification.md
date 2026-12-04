# Kiểm chứng PR2 #332

Base sau rebase `939678a912d1229b451e54be5dd2be0d705f878a` (PR1 #334).
Head CI của #337 là `f239fac3d3139fc53ad6cd0f3ec29847d8cbf289`.

## RED và PASS cục bộ

`node --import tsx --test test/reasoning/g5-pilot-critique.test.ts` trả mã
`1` trước khi sửa production, với bốn ca fail. Ba ca đầu không load được
module PR2, ca custody thiếu API kiểm đường dẫn dành riêng cho pilot.
Đây là RED ở ranh giới API mới. Sau khi triển khai, cùng bốn ca trả mã `0`.

| Ca | Điều kiểm tra khi PASS |
|---|---|
| Outbox identity | Event ID lặp lại cho cùng scope, turn và reason. Đổi scope hoặc reason tạo ID riêng. |
| Standard schedule | Chỉ cho phép prefix theo thứ tự `ba → architecture → qa → security`. |
| Kill switch và deadline | Chấp nhận gate đang mở. Từ chối gate đóng, lỗi đọc và deadline đã qua. |
| Claude token custody | Đọc canary hợp lệ. Từ chối forbidden root, symlink parent và directory mode mở. |

Bộ regression liên quan chạy 63/63 ca. `typecheck`, `lint`, `build`
và toàn bộ `check:*` chạy riêng đều PASS. Lượt suite tổng gặp hai lỗi
SIGKILL trong runner guard đã tái hiện trên base và ba lỗi BR-20 khi sandbox
từ chối bind loopback (`EPERM`). Ca manifest count và wrapper pin phát hiện
trong quá trình triển khai đã được sửa và PASS trong bộ regression liên quan.

## Lane PostgreSQL và Temporal

`integration-temporal-lifecycle` chạy `npm run test:temporal-lifecycle:it`.
Các ca `#332 G5 prepare through pinned shell and durable critic fences`
đi qua `/bin/sh deploy/g5/host/g5-pilot.sh prepare`, PostgreSQL và Temporal
thật, với OpenRouter loopback và Claude launcher fixture chỉ được bật qua
`G5_TEST_PILOT_CRITIC` trong test preload. Baseline cũng giữ các ca pin
độc lập `BLOCKED planning_services` và `BLOCKED dispatch_services_pin`.

| Ca CI | Bằng chứng cần ghi |
|---|---|
| `critic-closed` | FAIL-before trên PR1 dừng tại `BLOCKED plan_critique`. PASS-after tới `BLOCKED pilot_planning_disabled` sau planner settlement và zero critic start, charge, publish. |
| `critic-pass` | Bốn start, settlement và verdict, bốn session/invocation riêng, encrypted observation, plan digest trùng author custody, replay giữ counters và admission đóng ở `awaiting_approval`. |
| `critic-busy` | Outbox và Owner inbox có một event sau hai retry đồng thời, zero start/charge/verdict/publish. |
| `critic-wrong-model` | Một start và settlement, zero verdict/publish, một notice, replay giữ counters. |
| `critic-lost` | Lỗi lưu encrypted observation sau start. Giữ đúng một reservation, zero settlement/verdict/publish, replay sau khi bỏ trigger vẫn giữ counters. |
| `critic-grant`, `critic-evidence` | Đổi grant epoch hoặc export ACL trước start slot hai. Chỉ có một start, settlement và verdict, zero publish. |
| `critic-kill`, `critic-deadline` | Gate đóng hoặc deadline bền hết sau slot đầu. Chỉ có một start, settlement và verdict, zero publish. |
| `critic-publish`, `critic-objection` | Đóng gate ngay trước publish hoặc có objection P0 chưa có closure. Có bốn start, settlement và verdict, zero publish. |
| `critic-final-grant`, `critic-final-evidence` | Đổi grant epoch hoặc export ACL sau khi reserve slot hai. Hai reservation, chỉ một provider start và verdict, lượt bị từ chối được ghi failed, zero publish. |
| `critic-cleanup-pending` | Launcher chưa xác minh cleanup. Lease vẫn mở, observation và settlement chưa có. Replay giữ nguyên số start và reservation. |
| `critic-relay` | Inbox lỗi sau commit outbox. Sau khi hết deadline critique, relay gửi cùng event ID, ghi ACK và chạy lại trả zero event. |

### F-07 · Caller trên PR1 và head #337

PR1 có cùng Git tree `c54f11df36a182c8a5f98812959afd57886aa246` ở commit
admission `5e4212e` và commit sau squash `939678a`. Job Temporal lifecycle
chạy trên `5e4212e` và ghi `exitStatus=0`. Job sau squash xác minh tree
và canonical check `145137873819`. Ca #331 trong tree này gọi pinned shell,
kiểm đúng một planner request, settlement, một Goal và zero plan, approval,
claim khi caller trả `BLOCKED plan_critique`. Những số đếm này đến từ
assertion của test. [Admission Temporal PR1](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/47360765125/job/145137678119) · [Kiểm chứng tree sau squash](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/47367700708/job/145161888471) · [Assertion PR1](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/blob/939678a912d1229b451e54be5dd2be0d705f878a/test/integration/g5-pilot-dispatch.ts#L615)

Trên `f239fac`, log CI `dev/handoffs/agentic-v2/night/ci337b-fail.log`
ghi đúng `CANDIDATE_SHA` ở dòng 27. Caller #331 qua ở dòng 4794
(`ok 27`). Qua pinned shell, `critic-closed` dừng sau planner settlement
với zero critic start và plan (`ok 1`, dòng 43). `critic-pass` có bốn
start, bốn settlement, bốn verdict và một plan (`ok 2`, dòng 50).

F-04 qua trên cùng head. `critic-relay` nhận `BLOCKED workflow_notice_inbox`
khi thiếu thư mục. Sau deadline, hai lần relay trả 1 rồi 0, giữ cùng
event ID và ghi ACK (`ok 15`, dòng 238). Tổng cộng 14/15 ca #332 qua.
Ca đỏ duy nhất là `critic-final-evidence` (`not ok 13`, dòng 127).
CI ghi hai reservation, hai settlement, một verdict và một notice thừa.
SHA-256 của log là `3643446805e2f0aa23c64d4feadec7b2ba5b79dd498e15c05b5a3fbd04e929d7`.
[Assertion caller và critic tại f239fac](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/blob/f239fac3d3139fc53ad6cd0f3ec29847d8cbf289/test/integration/g5-pilot-dispatch.ts#L714)

### Kiểm chứng patch cục bộ trên `f239fac`

- Phép thử tập trung dùng cùng fixture trên head gốc và worktree có patch.
  Fixture cấp lease và ném `EvidenceFailure('evidence_denied')` ở lần kiểm
  cuối trước provider start. Activity, mã hóa observation, settlement và
  readback dùng mã production với PostgreSQL 17.5 nhúng. Head gốc trả
  `unavailable`. Với patch, provider start bằng 0, hai lần readback đều
  trả `invalid_input` và ledger có đúng một settlement `failed` cho slot này.
- Ma trận I-MTX-1 qua 4.444 ô dưới `v2_app`, gồm ba bảng migration 0062
  và quyền INSERT/UPDATE theo cột. Recovery 061 → 062 giữ history cũ,
  thêm đúng digest 0062 và chạy lại idempotent. Phép thử relay riêng qua
  cả bước thiếu inbox, phát lại cùng event và ghi ACK.
- 201 regression test qua. `typecheck`, `lint`, `build` và năm script
  `check:*` qua. Ca tích hợp `critic-final-evidence` bổ sung kiểm tra
  settlement `failed` và replay sau khi phục hồi export ACL. Lượt chạy
  15 ca #332 cục bộ dừng ở `Network.start()` vì Testcontainers thiếu
  Docker runtime. Kết quả end-to-end sau patch còn chờ lane Temporal.

Host proof trên Mac mini và ma trận custody chín phép thử ở trạng thái
**BLOCKED** cho tới khi có runtime, credential và witness đã duyệt.
[Runbook host](g5-host-runbook.md)
