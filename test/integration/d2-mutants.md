# D2 PR #130 · Regression và mutant

Base review `0952025d74c1dfa9f7c05aef7890d957f44f7e6d`. Candidate là worktree r5 cộng bản sửa Sol.
CI chạy `npm run test:it` trên PostgreSQL với login thật, transaction độc lập và journal/witness fixture.
Chạy từng mutant độc lập từ candidate. Với mutant sửa SQL, cập nhật SHA-256 của 0035 trong
`recovery035Manifest` **chỉ trong bản mutant** để recovery/035 vào đúng assertion nghiệp vụ.
Lưu SHA base, mutant, fixed và TAP của assertion đỏ cùng positive control xanh. PG đang chờ CI.

| Finding / ca | Mutant và oracle phải đỏ |
| --- | --- |
| F-02 · hai endpoint cùng allowlist | Thay so sánh origin của tuple đã claim bằng kiểm tra origin thuộc tập phẳng. Request pin A nhưng origin B phải bị deny trước prepare. Handle đã claim phải từ chối lần gọi thứ hai. |
| F-03 · grant khác Brain | Bỏ block `v2.live_grant(..., 'brain', i.brain_id, 'read', 'reason')` trong `record_brain_read_allow`. Readback độc lập thấy allow và binding sai target. Receipt đúng target là đối chứng. |
| F-04 · expiry lúc chờ send | Thay hạn trả từ `lock_brain_forward` bằng request deadline tại ingress. Nhánh JWT ngắn hơn deadline gửi được sau khi hết hạn. PG đối chiếu cả ticket và JWT ngắn hơn. |
| F-06 · tenant / actor | Tenant: bỏ `t.invocation_digest_v1 = invocation_digest` ở consume. Ticket của Product A và invocation Product B trả nhầm mapping. Actor: bỏ block worker membership/identity trong `brain_issuance_live`. Tắt riêng identity của actor A, giữ membership, mapping và grant live. Consume trả nhầm mapping trước khi identity được bật lại. |
| F-06 · generation | Bỏ so sánh generation kỳ vọng khi issue, lấy generation thực từ route vào ticket để các kiểm tra còn lại giữ nguyên. Caller đòi generation 2 lấy nhầm ticket generation 3. Đối chứng generation 3 vẫn cấp được. |
| F-06 · replay từng pha | Từng mutant bỏ UNIQUE budget của root, UNIQUE `ticket_id` của consume, UNIQUE `consume_id` của JWT hoặc UNIQUE `issuance_id` của claim. Oracle lần lượt thấy ticket thứ hai, hai consume thắng, JWT với handle mới hoặc claim với nonce mới. Mutant riêng bỏ `f.dispatch_xid = pg_current_xact_id()` phải mở được claim ở XID sai. |
| F-06 · revoke giữa login và JWT issue | Bỏ `brain_issuance_live` ở `commit_brain_jwt_issue` **và** `brain_read_jwt_append`. Broker trả JWT sau revoke A và readback thấy issuance sai. Sau revoke/ACK, B với inventory riêng vẫn mint → consume → issue được. |
| F-06 · settle cạnh tranh | Bỏ lock turn trong trigger settle: consume không chờ ở barrier. Hoặc bỏ lookup `brain_turn_records` trong `brain_issuance_live`: sau khi settle commit, consume của turn vẫn lộ mapping. Turn khác vẫn consume được. |
| F-06 · mất COMMIT ACK | Fault fixture commit trên PG rồi ném lỗi ACK tại caller. Bỏ đợi ACK ở consume hoặc claim: login/send xảy ra ở nhánh phải có 0. Bỏ đợi ACK ở root hoặc JWT issue: caller nhận material lẽ ra phải lỗi. Với dispatch ACK, thêm retry handoff: oracle số send 1 → 2. Đọc lại phase từ admin connection. |
| F-06 · restore bốn pha | Bỏ equality incarnation ở consume, JWT commit, claim, dispatch và lookup gate của `brain_issuance_live`, giữ gate/head. Replay journal suffix, rồi material cũ đi qua pha kế tiếp dù incarnation đã đổi. Ca claimed giữ nguyên XID/nonce để tránh xanh do guard XID. Invocation mới là đối chứng. |
| F-07 · pool hai connection | Dùng `dispatchPool` để checkout claim. Barrier giữ đủ hai dispatch connection trước khi cả hai claim. Oracle phải hoàn tất 2 response và 2 send trong hạn. |
| F-08 · phân loại outcome | Ép `BrainIssuanceFailure` thành unavailable ở seam. Consume bị deny hoặc JWT hết hạn sai outcome. Bỏ map lỗi tại gateway: revoke bị ghi retry bounded. PG ticket hết hạn phải trả timeout, 0 consume/login. |
| F-09 · 257 registrations | Bỏ riêng `.max(256)` của `Row.registrations` trong `registrations.ts`. Oracle đòi Zod `too_big` tại path `registrations`, maximum 256, và 0 receipt/binding/ticket tăng thêm. Fixture đặt expected_source_count=257 để không rơi vào cohort guard D1. |
| F-10 / S-01 · schema CREATE | Bỏ `REVOKE CREATE ON SCHEMA v2 FROM v2_policy`. Catalog oracle thấy `can_create=true`. Fixture cũng tái tạo ACL lỗi trong transaction riêng rồi rollback. |
| Fable P3 · membership | Trở về danh sách bốn role cũ. Migration chấp nhận audit role thừa kế receipt definer, trong test upgrade từ ledger 0034. |

Offline đã chạy mutate F-02, F-04 và F-08. Mỗi ca có assertion đỏ khi bỏ guard và xanh khi khôi phục.
