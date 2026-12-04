# Kiểm chứng PR2 #332

Base sau rebase `939678a912d1229b451e54be5dd2be0d705f878a` (PR1 #334).
Head CI của #337 là `36b2826a2b76f3136af3d13b52b0c53dc22e756b`. Kết quả cục bộ bên dưới dùng worktree có patch trên head này.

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

Trên `36b2826`, TAP ghi ca caller #331 `ok 12`, `critic-closed` `ok 18`
và `critic-pass` `ok 19`. Ca đóng gate có zero critic start, settlement,
verdict và plan. Ca thành công có bốn start, bốn settlement, bốn verdict
và một plan. Job sau đó trả mã 1 do cả file chạm timeout 540 giây. Lane
PostgreSQL dừng ở assertion liệt kê ba bảng migration 0062 còn thiếu trong
ma trận. [Temporal #337](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/47377299356/job/145196064813) · [PostgreSQL #337](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/47377299356/job/145196065052)

### Kiểm chứng patch cục bộ trên `36b2826`

- Trên PostgreSQL 17.5 nhúng (PGlite, pgvector), I-MTX-1 qua 4.444 ô
  dưới `v2_app`, gồm ba bảng critic và kiểm tra tập cột INSERT/UPDATE.
  Migration từ cut 061 tới 062 giữ nguyên history cũ, thêm đúng digest của
  0062 và giữ nguyên history khi chạy lại recovery và migration đầy đủ.
- Phép thử riêng gọi relay production với outbox trong PostgreSQL nhúng
  và inbox trên filesystem. Khi thiếu thư mục, relay trả
  `workflow_notice_inbox` và ACK còn trống. Sau khi tạo thư mục, hai lần
  relay trả 1 rồi 0. Inbox có đúng một file mang event ID ban đầu và
  database đã ghi ACK.
- 170 regression test qua. `typecheck`, `lint`, `build` và năm script
  `check:*` qua. Lượt chạy riêng `critic-relay` qua pinned shell vẫn bị
  chặn tại `Network.start()` vì Testcontainers không truy cập được Docker.
  Bộ 15 ca #332 hiện chạy trong file riêng, cùng script lifecycle và các
  timeout cũ. Kết quả end-to-end của patch cần lane có Docker và Temporal.

Host proof trên Mac mini và ma trận custody chín phép thử ở trạng thái
**BLOCKED** cho tới khi có runtime, credential và witness đã duyệt.
[Runbook host](g5-host-runbook.md)
