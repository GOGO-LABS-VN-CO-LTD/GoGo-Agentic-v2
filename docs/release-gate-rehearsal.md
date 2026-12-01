# G7 · Tabletop quyết định release

**AC** `#27:P0 Production qualification DoD / 3.01–3.04`. Một lỗi đủ quyết định **NO-GO**. Mỗi ca độc lập. Operator đọc cùng snapshot và áp dụng riêng input của từng ca, còn release reviewer ghi verdict và điều kiện xét lại. Mọi thao tác chỉ trên bộ hồ sơ offline.

## Snapshot và cách ghi biên bản

- Baseline tài liệu/caller `866b49c5392caaa6d7f482b8d1dbd2e00132b9bb`. Snapshot diễn tập dùng TAP lịch sử `pr198-ci-aa9b642.log`, SHA-256 `de309aa4305eefb962809044c346369bccad00edf5fb0fcedd4203220be1e57a`. Run lịch sử chạy head `aa9b642d6bbd3e53b3977900b2ca2222e7f8421b`. Ca `#12/1.02 and #12/1.01 reject A and admit B once after fresh Owner review` ghi A bị reject ở sequence 4, epoch 3, admission đóng. B được approve ở sequence 7, epoch 4, workflow sequence 8 có một admission. [Đăng ký case](../test/integration/temporal.test.ts) · [Assertions caller và thứ tự](../test/integration/temporal-replan.ts)
- Ghi candidate SHA, snapshot ID/digest, tên ca, environment, scope, Goal, actor, reason, evidence đã thấy, evidence còn thiếu, verdict và điều kiện xét lại. So thứ tự theo sequence trong cùng lineage. Dùng full digest, plan revision và scope epoch của B cùng approval ID để nối receipt với admission.
- Input âm dưới đây là biến thể tabletop của hồ sơ. Giữ log nguồn nguyên vẹn. Với ca thiếu evidence, bỏ approval B khỏi hồ sơ đang xét và giữ trace admission. Với ca bypass, giữ approval B và đánh dấu biến thể trace đặt admission trước sequence 7. Lời khai của tabletop chỉ ghi verdict từ input được xét.

## Bốn ca NO-GO

| AC và input từ snapshot | Người xét và evidence phải đối chiếu | Verdict và điều kiện xét lại |
| --- | --- | --- |
| **3.01 · Thiếu evidence áp dụng.** Hồ sơ B còn status `executing` và trace admission, thiếu receipt approval B. | Operator lần [handbook](operator-handbook.md#102--reject-a-replan-approve-b). Release reviewer đối chiếu receipt decision gắn actor/principal, review, full digest, revision, scope epoch, approval ID, command sequence và đúng candidate SHA. Ghi rõ thiếu receipt approval B. | **NO-GO · thiếu evidence.** Xét lại khi receipt B hợp lệ được cung cấp và nối được với trace admission sau approval. |
| **3.02 · Còn P0/P1.** Xét hồ sơ B có một finding P1 mở trong ledger của candidate. | Independent verifier và release reviewer đọc finding ID, severity, DoD, digest candidate, fix SHA, tested SHA, verifier và disposition receipt. Dùng [FindingClosureReader](../src/planning/finding-closure.ts) theo [handbook](operator-handbook.md#103--xác-minh-fix-p1). | **NO-GO · P1 mở.** Xét lại khi readback cho thấy finding resolved với verification độc lập PASS đúng fix SHA và candidate. |
| **3.03 · Approval bypass.** Giữ approval B ở sequence 7. Trace của biến thể ghi admission B ở sequence 6, trước approval chính xác. | Owner xác nhận receipt B. Release reviewer đối chiếu cùng scope, revision, digest, epoch, approval ID, ordered outbox/Temporal lineage và worker `plan.admit` receipt. [Ordered admission](../test/integration/temporal-replan.ts) | **NO-GO · bypass.** Giữ admission đóng. Xét lại sau khi điều tra, reconcile effects đã có và thấy exact-head trace chứng minh current approval đứng trước đúng admission. |
| **3.04 · Unsafe duplicate effect.** Dùng nhánh replay wake sau approval B làm điểm xuất phát. Biến thể readback ghi hai mutation đã xảy ra trên cùng target cho cùng logical effect. | Execution operator và release reviewer nối action/target, idempotency key, attempt/lease fence và effect receipt với hai durable remote outcomes. Phân biệt replay wake/delivery theo event ID với việc lặp mutation đã gây tác động. [Replay assertion](../test/integration/temporal-replan.ts) · [Effect reconciliation](../src/persistence/effects.ts) | **NO-GO · unsafe duplicate effect.** Giữ quarantine và đối soát cả hai outcomes. Xét lại khi xử lý xong hậu quả và evidence đúng head cho thấy retry/replay an toàn. |

## Receipt áp dụng cho PR

- Tested candidate SHA, run/job ID và artifact:
- Runtime receipt reject A → approve B → admit B: **chưa có receipt**.
- Runtime receipt crash/restore và effect reconciliation: **chưa có receipt**.

Sau push, đối chiếu TAP của `integration-temporal-lifecycle` (`npm run test:temporal-lifecycle:it`) cho đúng tên ca trên, trên PostgreSQL với app role/RLS và Temporal server/worker thật. Ghi head thực checkout, outcome của case, image digest và receipt đã redact. Với restore, thu case thực chạy của job PostgreSQL hoặc Temporal theo bước đang chứng minh và scope tương ứng. CI scope của ba file docs chỉ chọn `v2`. Cần run CI được chọn riêng cho integration trên đúng head. Job skip hoặc thiếu case giữ trạng thái **chưa có receipt**. [CI scope](../tools/ci-scope.ts) Dùng [#205](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/pull/205) để tra cứu copied-state lane. Receipt lịch sử trong snapshot dùng cho tabletop này.

Live route, Owner walkthrough, OD-7/SLO/RTO/RPO, independent-host DR, GoGo/B và release sign-off **BLOCKED**.
