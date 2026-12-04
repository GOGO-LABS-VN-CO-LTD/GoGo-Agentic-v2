# Kiểm chứng PR2 #332

Base sau rebase `939678a912d1229b451e54be5dd2be0d705f878a` (PR1 #334).
Patch review nằm trong worktree của #337 tại `613057c`.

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

Run [47366654000](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/47366654000)
ghi `CANDIDATE_SHA=126fe7b`. Ca #331 kiểm caller dừng ở
`BLOCKED plan_critique` sau planner settlement với cấu hình PR1. Ca
`critic-closed` qua, mười ca #332 còn lại lỗi. Hai lần đọc workflow head
của critic đã dùng `PlanPath`, làm sai workflow key vốn được tính từ
`GoalPath`. Patch sửa cả lần bind và lần đọc ở fence.

Lượt local thử chạy ca #331 và `critic-pass`. Testcontainers dừng ở
`Network.start()` vì runtime Docker không truy cập được. Bằng chứng
caller trên commit PR1 và CI của patch cần ghi SHA checkout, exit status,
block reason và effect counts. Migration `0062_pilot_critic_turns.sql`
có pin cập nhật và nằm trong recovery cut `recovery/062`.

Host proof trên Mac mini và ma trận custody chín phép thử ở trạng thái
**BLOCKED** cho tới khi có runtime, credential và witness đã duyệt.
[Runbook host](g5-host-runbook.md)
