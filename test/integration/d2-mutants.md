# D2 PR #130 · Regression và mutant

Base vòng cuối `1658314072a750479a61d3b6244492da86bde683`. Job `integration-postgres`
chạy `npm run test:it` trên candidate. Mỗi dòng TAP JSON có `mutant_id`, `assertion`,
`base_sha256`, `mutant_sha256`, `fixed_sha256`, kết quả green/red/green và `candidate_sha` trong CI.
Ba SHA-256 định danh trạng thái catalog theo `sha256(JSON.stringify({ id, definitions }))`.
`definitions` lấy từ PG theo thứ tự guard, dùng `null` khi đã gỡ UNIQUE.
SHA của checkout do CI cung cấp. Bằng chứng chạy PG nhiều backend trên candidate chờ CI.

Fixture chỉ chạy trong DB dùng một lần `v2_d1_registry`. Mỗi mutant dùng một transaction
và cùng dữ liệu đầu vào cho ba lần chạy. Probe dùng session authorization của login fixture để đi qua
entry point, RLS và guard thật. SAVEPOINT hoàn tác cả phase write, role và thay đổi dữ liệu.
Sau lần thử mutant, rollback DDL, đọc lại catalog và chạy lại chính assertion. Transaction ngoài
luôn rollback. Lỗi SQL, nhầm predicate, mutant còn xanh hoặc fixed còn đỏ đều làm test fail.

| Mutant ID | Hành vi làm assertion đỏ |
| --- | --- |
| `tenant`, `actor` | Consume trả mapping cho invocation Product B trên ticket A hoặc identity A đã tắt. |
| `live-grant` | Tăng đúng revoke epoch của grant. Bỏ kiểm live grant trong cohort cho phép consume ticket cũ. |
| `generation` | Yêu cầu generation 2 lấy ticket của route 3. |
| `replay-issue`, `replay-consume`, `replay-jwt`, `replay-claim` | Gỡ riêng UNIQUE budget hoặc FK-parent uniqueness của từng phase. Lần hai nhận ticket, mapping, issuance hoặc claim. Claim dùng nonce và dispatch XID mới. |
| `dispatch-xid` | Dispatch transaction khác nhận quyền gửi bằng claim và nonce cũ. |
| `incarnation` | Sau restore và approval mới, bỏ hai so sánh incarnation cho phép consume ticket trước restore. |
| `credential-revoke` | Sau revoke A giữa login và issue, bỏ guard status, tombstone và native debt cho phép ghi JWT issuance của A. B vẫn có positive control độc lập. |
| `settled-turn` | Sau settle đã commit, bỏ settled-turn lookup cho phép consume cùng turn. |

## Kết quả local vòng cuối

Smoke riêng trên PGlite PostgreSQL 17.5 WASM, một backend, schema 0035 thật. Mất ACK sau
commit stage và mất reconnect giữ gate đóng, 0 ticket. Key sai, receipt cũ bị từ chối,
confirm đúng key chạy hai lần thành công. Mười probe nghiệp vụ dưới đây chạy cùng oracle và
định nghĩa mutant của fixture, dùng dữ liệu tổng hợp. Mỗi dòng đã đo green/red/green,
actual `true` so với expected `false` tại assertion ghi ở bảng trên.
Hai ca `replay-claim`, `dispatch-xid`, race loader và toàn bộ suite native chờ `integration-postgres`.

| Mutant ID | SHA-256 catalog base = fixed | SHA-256 catalog mutant |
| --- | --- | --- |
| `tenant` | `cffaaf3ae59c599e1132ede19a3ea43d51103c83f5583d70b538d8827915bde4` | `00ca7479af8242c08662ae4215f455153c78e8cac9dda799145558ab911ea1f2` |
| `actor` | `1db8a26afdfe97a6526cd8d7ecfc0cf47ef67620a6bc08260977f45c2c569bcb` | `7188ced0f4a915d0a8dcd92da1e7015a94c069a82fa5ed4e57fe83a96078d6f5` |
| `live-grant` | `97641482d573690c7579c7677bfdadaf347794111436f7fc9f72cb6ec10a53a8` | `0e1311ce35253507c72a36aea899513d965003e32db88ed0d09bc16f5b247913` |
| `generation` | `33fd7f6f4cc63375d39e710ec27e173988457a8da251389979bc6ab88ab16c02` | `95968bb0d09ae669c461c6497065c6d0754680e0ee946cde06698d88fd78cc72` |
| `replay-issue` | `1b6e1cd8e9657b820def43f2752c175b6f5e6397550c486c2a5a8454d201eb4f` | `1077dc76329c69be6e216851fc429d57c97b5d3c33edf9ec23acd07de279b222` |
| `replay-consume` | `4bfa3ef9c09410a4a2dcabc5306c09aaf22ad6d5a89b7605220b0f86ded03a9e` | `04a3f9b4db0b38f75af18d1238f85a6862191c22b5b42be196f4076c11c38d26` |
| `replay-jwt` | `9df9f98cc06e632926af88f5acb8eb55823330418ebf9cfff57d9e3bdef94672` | `c05e9cedcf587795f8425975fa7e8ed0005125c2c0651a806e93888c368bba16` |
| `credential-revoke` | `3ba0643d41ae98422c7cd46847597f5050722371fc585ac9f44b8cb286aec8fc` | `3d15d23ac8b9e9531433b260c8b39e4b46f7ef6077a41e39cac21151a9725519` |
| `settled-turn` | `f06a301a4ea8975b5df254a35d794e7f0b976fd2b455799576caef0987651963` | `b9bab4be7c1ff8c47551d11333ce61fabd184e6515750bbe6c277a13a7804206` |
| `incarnation` | `dcd2a8ce32b58c7a7c310485627a15c0af301104c7fcafa5e7207971d358e0a4` | `2ea69492a06022fd817fb3adc65a2f34e5dfa121fe44a80c58f0d6bc5fcc39df` |

## Các oracle regression và mutant lịch sử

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

## r7 · F-01 và D2 dormant

Base r7 là `b33c76f`. Oracle thiếu ingress đỏ trực tiếp trên r6 với
`Missing expected exception`, xanh trên r7. Tám mutant độc lập dưới đây đã đỏ trong sandbox,
sau khi khôi phục source cả bảy test D2 offline xanh.

| Mutant offline | Oracle đỏ |
| --- | --- |
| Bỏ `node:crypto.verify`, giữ chiều dài chữ ký | Chữ ký giả hoặc key khác qua verifier. |
| Bỏ `sha256(B) === pin.inventoryDigest` | Artifact rỗng được chấp nhận với pin của inventory có mapping. |
| Bỏ so sánh toàn bộ row bytes với row trước | Artifact đã ký và pin đúng nhưng đảo thứ tự được chấp nhận. |
| Bỏ kiểm tra bytes dư cuối artifact | Artifact đã ký, pin đúng, có byte dư được chấp nhận. |
| Bỏ so sánh challenge callback | Proof cũ tới được SQL reopen. |
| Bỏ đọc lại và đối chiếu pin khi giữ gate lock | Pin đổi trong callback qua được lớp kiểm Deployment. |
| Chấp nhận SQL reopen trả zero rows | Restore resolve khi chưa có xác nhận SQL `=== true`. |
| Bỏ guard dependency broker ở factory | Cấu hình production thiếu broker vẫn dựng credential provider. |

Các mutant PG sau chờ chạy trong CI, mỗi ca giữ positive control:

| Mutant PG | Oracle đỏ |
| --- | --- |
| Bỏ encode/hash ở loader, giữ khóa và receipt | Verifier login gửi typed actor sai với digest hợp lệ của bytes khác, projection/receipt xuất hiện. |
| Bỏ so sánh projection hai chiều hoặc bỏ kiểm tra lại projection khi reopen | Mapping sai cùng count qua loader hoặc row mất sau load vẫn mở gate. |
| Cho login recovery quyền hoàn tất hàm cũ, phục hồi thân hàm 0034, hoặc bỏ trigger bảo vệ direct update | Login recovery gọi reopen cũ hoặc update mở gate khi thiếu proof. |
| Bỏ receipt/deployment approval tại `brain_issuance_lock_gate` | Signed inventory với approval NULL mở SQL issue/consume/claim. Ca có material hợp lệ quan sát login hoặc prepare trước khi test từ chối. |
| Cho restore chép proof vừa chọn vào `brain_issuance_proof_id` | Rotation vừa reconcile cấp ticket trước khi deployment duyệt receipt mới. |
| Mở gate ở transaction stage | Fixture commit stage trên PG, làm mất ACK và từ chối checkout tiếp. Đọc lại proof đã stage, gate đóng, 0 ticket. Confirmation với receipt cũ hoặc key sai thất bại. |
| Gỡ FORCE RLS, mở EXECUTE cho PUBLIC, hoặc cấp UPDATE/DELETE/TRUNCATE cho definer | Catalog oracle, login probes hoặc I-MTX-1 đỏ. |
| Bỏ UNIQUE/khóa hoặc nhánh trả receipt hiện có | Hai loader độc lập nạp đồng thời hoặc retry trả proof khác, thêm receipt hoặc lỗi. |

## D2b-2 pha 1 · #141

Base PR `beaf5ac`. Shard `integration-postgres` chạy fixed `commit`,
`prepare-ack-lost` và `caller-abort`, rồi chạy bốn mutant TypeScript: ba mutant
đầu dùng oracle và barrier `prepare-ack-lost`, mutant cuối dùng oracle `caller-abort`
(S-142-01: caller huỷ khi sender đã arm sau PREPARE ACK; ROLLBACK PREPARED bị trễ
200 ms để checkout bị thu kịp đóng trước khi lệnh tới PG). Harness nạp bản sao source trong thư mục tạm. Probe 0037 thay
DDL trong savepoint rồi rollback.

| `mutant_id` | Biến thể | Assertion FAIL-before bắt buộc |
| --- | --- | --- |
| `dispatch-plain-transaction` | Thay PREPARE bằng `SELECT 1` dưới cùng barrier, giữ transaction thường. | `gate and advisory revoke remain blocked by PREPARE after backend death` → `false`, cần `true`. |
| `dispatch-arm-before-ack` | Arm trước khi nhận ACK. | `PREPARE without ACK arms zero senders` → `1`, cần `0`. |
| `dispatch-missing-sender-fence` | Bỏ kiểm tra sender đã mất quyền ghi. | `live sender keeps the prepared fence` → `resolved`, cần `held`. |
| `dispatch-resolve-on-caller-signal` | Checkout dùng signal của caller thay vì signal riêng từ PREPARE trở đi. | `caller abort after PREPARE ACK leaves zero prepared transactions` → `1`, cần `0`. |
| `ingress-peer-login` | Bỏ so sánh `t.worker_login::text` với `peer_worker_login` trong 0037. | `stale ingress login receives zero claims` → mutant tạo claim với peer A sau rebind W. |

TAP JSON của bốn mutant TypeScript chứa `mutant_id`, `assertion`, `candidate_sha`
(trong CI), `fixed_sha256`, `mutant_sha256`, giá trị thực tế, giá trị kỳ vọng và
kết quả red/green. Chỉ emit sau khi fixed pass và mutant fail đúng assertion
nghiệp vụ. Lỗi parse, build, khởi động hay timeout không được tính.
