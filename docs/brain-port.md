# Brain read port v1

Composition tin cậy truyền resolver của execution hiện tại và bộ đọc live policy vào `createActivityBrainCalls`. Activity chỉ nhận hàm `mint` đã freeze. Gateway dùng verifier riêng của composition. Resolver lấy Product, Goal và participant từ execution đã xác thực, kèm Task và Run ID nếu có. Live policy cung cấp read grant, generation, tập source registration đã cố định và canonical memory head. Gateway kiểm quyền khi mint, khi bắt đầu invocation, trước từng lần search và trước khi trả evidence đã xác minh.

Mỗi cặp caller Product và target Brain scope có một adapter. Binding pin provider, phiên bản, generation, endpoint, opaque dataset ID, retrieval-only mode và các giới hạn. Adapter khai báo capability manifest đã xác nhận khi kích hoạt. Mỗi search nhận một credential của principal hiện tại và một dataset ID. Adapter trong phần 2 phải giới hạn response bytes ngay khi đọc stream, tuân thủ deadline và abort signal, rồi chuẩn hóa response theo strict envelope có version. Gateway pin digest của binding khi chấp nhận route và pin fingerprint của credential hợp lệ trước search đầu tiên. Các invocation tiếp theo lấy binding từ allowlist của gateway, kiểm cùng digest và cùng credential trước khi search. Khi binding, credential hoặc generation đổi, Activity cần lấy quyết định cấp quyền mới và mint call mới.

Một source registration pin locator digest, evidence reference và protected provenance digest. Provenance digest bao gồm origin revision, contributor, lineage và freshness do collector hiện có quan sát. Policy đánh dấu nguồn đủ điều kiện cho factual claim. Instruction, summary và inferred fact chỉ dùng để trích dẫn. Port trả metadata và span đã xác minh. Consumer dùng collector để kiểm quyền lại khi đọc, hiển thị hoặc export. `brainEvidence` chiếu ra các evidence reference đủ điều kiện và trả `context_recovery_required` nếu yêu cầu bắt buộc thiếu citation phù hợp.

Recall cần canonical head của memory ID do live policy cung cấp. Protected citation transaction kiểm exact revision, các revision mới hơn nhìn thấy được và `v2.can_memory`. Canonical head chặn cả trường hợp revision mới hơn bị RLS ẩn. Broker hiện có kiểm denial watermark độc lập trước khi đọc. Recall trả citation dành riêng cho memory, ngoài đường chiếu sang factual claim.

## Các ngoại lệ lịch sử ngoài application source

- `migrations/0002_brain.sql` lưu chunk schema, RLS và lexical index ban đầu. `test/integration/postgres.test.ts` giữ các fixture PostgreSQL cho isolation và lexical/vector search.
- `docs/adr/0001-v2-architecture.md` và issue snapshot `docs/inputs/issues/34.json` lưu thiết kế retrieval và comparator ban đầu.
- `tools/benchmark-judge.ts` chứa OpenRouter inference transport của benchmark dành cho operator. `tools/bench-sample.ts` gọi transport này. Integration test truyền test transport qua dependency injection. Guard chặn application import tool này.

## Bằng chứng cho Refs #9

Standard check kiểm các hành vi BR-01, BR-02, BR-03, BR-04, BR-06, BR-07, BR-09, BR-10, BR-12 và BR-13 ở gateway bằng scripted adapter và phản hồi SQL có kiểm soát. Suite cũng kiểm invalid reply, rate limiting, forged call và mixed hits. Các test đi qua code của protected collector và artifact reader. Gate của A3 vẫn cần ma trận BR đã đối soát trên exact candidate SHA, gồm forged call, mixed hits, deletion/restore, memory revocation và ACL phía provider. Runtime receipt chứa request digest và metadata vận hành theo allowlist. Real harness cần gắn receipt với BR-ID của từng kịch bản.

## Activity tin cậy và consumer (phần 2b)

`src/brain/activity.ts` là composition tin cậy. `createBrainTurns` nhận execution resolver, live policy, kho snapshot đã đóng băng, collector, credential provider, factory route và audit sink. Mỗi lần gọi chạy trong một Temporal Activity và đọc identity của workflow, activity và attempt từ `Context.current()`, không lấy từ caller. Mỗi invocation tạo call registry và gateway riêng. Không có quyết định cấp quyền nào được giữ qua các invocation. Resolver nhận identity đó cùng participant và được hỏi lại ở mỗi lần kiểm của gateway. Câu trả lời của resolver phải đúng Goal và participant của turn, nếu không thì bị deny.

Kho snapshot trả từng Brain partition gồm Brain, scope, purpose, query và các evidence ref. Mọi ref phải thuộc evidence đã đóng băng của turn và đúng Brain, scope của partition. Kho snapshot còn phân loại ref nào đến từ Brain retrieval. Nếu một ref như vậy không thuộc partition nào, kể cả khi kho trả danh sách rỗng, turn bị từ chối chứ không được coi là không có Brain evidence. Lịch sử workflow chỉ chứa ID và digest, không chứa query.

Activity mint call cho mọi partition trước khi kích hoạt route hay làm provider I/O. Mỗi partition có đúng một search do gateway cấp quyền trong một invocation. Probe kích hoạt route không thuộc điều kiện này. Đó là nghĩa vụ của factory route: không search bằng credential khác credential của participant, hoặc được attest theo generation bên ngoài turn. Factory route trong `brain-real` là harness và có chạy các probe kiểm soát.

Chỉ quyết định cấp quyền (`brain_call_denied` và các mã deny của grant, scope) mới thành `denied`. Resolver hoặc policy lỗi và reply policy sai dạng thành `unavailable`. Hết deadline thành `timeout`. Participant không có quyền nhận `denied` với zero lần gọi adapter, credential và route. Kết quả chỉ gồm ref, digest và receipt. Snapshot digest không phụ thuộc participant, nên builder và từng critic so được cùng một snapshot, mỗi bên với permission check riêng. Hit ngoài các ref đã đóng băng bị bỏ. Thiếu ref, lỗi provider, route không kích hoạt được hoặc snapshot không gắn với evidence đã đóng băng đều trả outcome tường minh, không bỏ qua im lặng. Mỗi invocation ghi receipt và snapshot digest vào audit sink `record` trước khi dùng outcome, kể cả các nhánh trả sớm. `none` là bằng chứng duy nhất cho thấy turn bỏ qua port hợp lệ, còn `invalid` đánh dấu lỗi của snapshot store tin cậy. Ghi thất bại thì turn dừng ở `unavailable`. Vì vậy khi audit sink ngừng hoạt động, mọi reasoning turn của deployment dùng `createBrainTurns` đều dừng, kể cả turn không có Brain evidence. Slice cung cấp sink lưu bền phải đáp ứng yêu cầu này: sink cần độ sẵn sàng ngang reasoning path. Lỗi ném ra trước khi có snapshot (snapshot store lỗi hoặc trả sai schema) không phải outcome: Activity thất bại và Temporal ghi lại lần thất bại đó. Nơi lưu bền cho sink thuộc slice cung cấp composition thật.

`createReasoningActivity` bắt buộc có `Config.brain`. Giá trị là composition này, hoặc hằng opt-out tường minh `NO_BRAIN`. Thiếu field là lỗi kiểu, và lúc chạy sẽ ném `brain_gate_required`. Với composition, `perform()` gọi nó cho mọi turn: builder, từng critique slot, resume, handoff và turn hẹn giờ. Lệnh gọi nằm sau bước selection và trước assembly, reservation hay launch model. `requireBrainEvidence` ánh xạ outcome vào failure sẵn có của collector:

- `denied` thành `evidence_denied`. Builder chờ ở `evidence_denied`. Critique nhận `invalid_input` và được ánh xạ thành `GOAL_AUTHORITY_REVOKED`.
- `unavailable`, `timeout`, `rate_limited` và `cancelled` thành `policy_unavailable`: gửi notice `context_recovery_required` rồi retry Activity.
- `stale` thành `stale_evidence`. Snapshot đổi thành `source_changed`. Các lỗi còn lại thành `missing_evidence`.

Nội dung Brain truy hồi là dữ liệu không tin cậy. Nó không có đường nào để mint `AuthorizedBrainCall`, tạo tool call, grant hay approval. R03 không khẳng định cô lập graph traversal.

Bằng chứng: `test/brain/activity.test.ts` và `test/brain/reasoning-brain.test.ts` chạy Activity `reason` thật trong `MockActivityEnvironment`. `test/temporal/brain.test.ts` chạy cùng đường đó trên Temporal server đã pin, với `V2_TEMPORAL_UNIT=1`. Test này có fixture chứa instruction, một bước retry phía server và phép quét history. Trạng thái trong `brain-real`:

- BR-27: probe chạy composition Brain trong một Activity context dựng từ `@temporalio/activity` (`test/brain-real/activity-context.ts`), không có Temporal server. Receipt giữ nhãn `mock_activity_environment` vì validator trên develop yêu cầu đúng chuỗi đó. Receipt brain-real chính thức trên đúng candidate SHA ghi trong PR #75 và issue #81 (không ghi SHA trong file này vì đổi file sẽ đổi SHA).
- BR-07 và BR-10 vẫn bị chặn: theo thiết kế mini §8.1, hai dòng này cần Temporal server thật trong lane.
- BR-28 vẫn bị chặn: dòng này cần thử ghi bằng quyền coder, nhưng read port không có thao tác ghi. Cần owner của kịch bản sửa dòng.
- BR-02 vẫn bị chặn: pause controller của lane chỉ chạy một chu kỳ, và chu kỳ đó dành cho BR-09.
- BR-20 vẫn chờ một Temporal server trong lane `brain-real` để quét history.

## Finding còn mở cho phần 2

- **F-04 P1, đóng một phần.** Cơ chế đã có: Activity tin cậy theo từng invocation, gate bắt buộc, builder và critic dùng cùng snapshot với permission check riêng, deny trước I/O. Còn mở:
  - **Đã có (A3 S10 / D-8):** composition root `src/reasoning/root.ts`. `createProductionReasoning` dựng reasoning Activity với `brain = createProductionBrain(...)`, tức `createBrainTurns` trên các port live, đặt cuối cùng để không field nào ghi đè. Root không bao giờ dùng `NO_BRAIN` và từ chối khởi tạo (`brain_port_required:<port>`) khi thiếu port. Guard `test/brain/composition-root.test.ts` dùng TypeScript type checker để resolve symbol (qua import alias và namespace import), yêu cầu `src` gọi `createReasoningActivity` đúng một lần, tại root, và `brain` resolve tới `createBrainTurns(...)` thật; dùng factory như giá trị, element access, dynamic import hay tên bị che (shadowing) đều bị từ chối. Root tự dựng audit sink lưu bền `PostgresBrainAudit` (migration 0031) từ broker và context của reasoning worker (`config.broker`, `config.store.context`); caller không truyền được sink nào khác và `createProductionBrain` chỉ nhận đúng instance của class đó. Sink lỗi hoặc quá hạn thì turn dừng ở `unavailable`; deadline của sink được đưa vào transaction (`lock_timeout`, `statement_timeout`) nên một lần ghi đã báo `unavailable` không bao giờ commit muộn. Root chỉ là factory: không có `main`, không đọc env hay SSM, không deploy.
  - **Còn mở, là port bắt buộc của root:** execution resolver và live policy (G4 S6a-1, cần PolicyGate/PrincipalBroker của #74); snapshot store (G4 S6a-2); route và credential production (G8, #32/#34, chờ quyết định real-data host). Chưa có process nào của production gọi root.
  - Test `test/temporal/brain.test.ts` PASS trên Temporal server đã pin với exact head, gồm việc instruction truy hồi không tạo tool call hay approval khi chạy qua Temporal.
  - Receipt `brain-real` cho BR-27 trên exact candidate SHA. BR-07, BR-10 và BR-28 cần Temporal trong lane hoặc dòng kịch bản được sửa.
- **F-05 P1** — Thêm concrete Cognee adapter và chạy `brain-real` trên exact candidate SHA với PostgreSQL và Temporal. Ghi receipt theo BR-ID cho scoped credential, opaque dataset, ACL trước ranking, revoke/delete/restore, forged call và mixed hits.

Administrative ingest, governed memory writes và restore thuộc các hạng mục riêng.
