# Brain read port v1

Activity composition truyền hai thành phần tin cậy vào `createActivityBrainCalls`: resolver của execution hiện tại và bộ đọc live policy. Resolver lấy Product, Goal và participant từ execution đã xác thực, kèm Task và Run ID nếu có. Live policy cung cấp read grant, generation, tập source registration đã cố định và canonical memory head. Gateway kiểm quyền khi mint, khi bắt đầu invocation, trước từng lần search và trước khi trả evidence đã xác minh.

Mỗi cặp caller Product và target Brain scope có một adapter. Binding pin provider, phiên bản, generation, endpoint, opaque dataset ID, retrieval-only mode và các giới hạn. Adapter khai báo capability manifest đã xác nhận khi kích hoạt. Mỗi search nhận một credential của principal hiện tại và một dataset ID. Adapter trong phần 2 phải giới hạn response bytes ngay khi đọc stream, tuân thủ deadline và abort signal, rồi chuẩn hóa response theo strict envelope có version. Khi generation đổi, Activity cần lấy quyết định cấp quyền mới và mint call mới.

Một source registration pin locator digest, evidence reference và protected provenance digest. Provenance digest bao gồm origin revision, contributor, lineage và freshness do collector hiện có quan sát. Policy đánh dấu nguồn đủ điều kiện cho factual claim. Instruction, summary và inferred fact chỉ dùng để trích dẫn. Port trả metadata và span đã xác minh. Consumer dùng collector để kiểm quyền lại khi đọc, hiển thị hoặc export. `brainEvidence` chiếu ra các evidence reference đủ điều kiện và trả `context_recovery_required` nếu yêu cầu bắt buộc thiếu citation phù hợp.

Recall cần canonical head của memory ID do live policy cung cấp. Protected citation transaction kiểm exact revision, các revision mới hơn nhìn thấy được và `v2.can_memory`. Canonical head chặn cả trường hợp revision mới hơn bị RLS ẩn. Broker hiện có kiểm denial watermark độc lập trước khi đọc. Recall trả citation dành riêng cho memory, ngoài đường chiếu sang factual claim.

## Các ngoại lệ lịch sử ngoài application source

- `migrations/0002_brain.sql` lưu chunk schema, RLS và lexical index ban đầu. `test/integration/postgres.test.ts` giữ các fixture PostgreSQL cho isolation và lexical/vector search.
- `docs/adr/0001-v2-architecture.md` và issue snapshot `docs/inputs/issues/34.json` lưu thiết kế retrieval và comparator ban đầu.
- `tools/benchmark-judge.ts` chứa OpenRouter inference transport của benchmark dành cho operator. `tools/bench-sample.ts` gọi transport này. Integration test truyền test transport qua dependency injection. Guard chặn application import tool này.
- `tools/openrouter-turn.ts` chứa OpenRouter inference transport cho real-node harness. Activity nhận `ApiTurn` qua dependency injection.

## Bằng chứng cho Refs #9

Standard check kiểm các hành vi BR-01, BR-02, BR-03, BR-04, BR-06, BR-07, BR-09, BR-10, BR-12 và BR-13 ở gateway bằng scripted adapter và phản hồi SQL có kiểm soát. Suite cũng kiểm invalid reply, rate limiting, forged call và mixed hits. Các test đi qua code của protected collector và artifact reader. Gate của A3 vẫn cần ma trận BR đã đối soát trên exact candidate SHA, gồm forged call, mixed hits, deletion/restore, memory revocation và ACL phía provider. Runtime receipt chứa request digest và metadata vận hành theo allowlist. Real harness cần gắn receipt với BR-ID của từng kịch bản.

Phần 2 cần concrete adapter, Activity composition cho caller thực tế và kiểm end-to-end với provider, PostgreSQL và Temporal. Phạm vi xác minh gồm builder, independent critique, scoped credential qua các endpoint cấu hình khác nhau, recovery/replan và kiểm quyền khi hiển thị hoặc export. Administrative ingest, governed memory writes và restore thuộc các hạng mục riêng.
