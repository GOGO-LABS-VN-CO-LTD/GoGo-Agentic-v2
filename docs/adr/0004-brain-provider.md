# ADR 0004 · Brain provider và thẩm quyền sử dụng evidence

Status **PROPOSED** cho tới khi có đủ bốn disposition. Owner đã ký vai trò Owner cho A3 rev2. Release verdict **NOT PRODUCTION READY**.

## Bối cảnh và phương án

[ADR 0001 §1, §2 và §4](0001-v2-architecture.md) giao cho Agentic cả kiểm soát quyền lẫn lexical/vector search, fusion, đánh giá HNSW và chuyển index/model. Tại basis `9fee84319ac14fb3696f22ba2ec3f80b3c306447`, chưa có `src/brain` và không có application reader/writer của `v2.chunks` trong `src/`, `tools/`, `deploy/`. Có thể đổi đường discovery trước khi phát sinh phụ thuộc ứng dụng. Forced RLS, protected artifact reads, immutable approval và replay vẫn là điều kiện để sử dụng evidence.

| Phương án | Quyết định và lý do |
| --- | --- |
| Agentic tự vận hành lexical SQL, exact vector/HNSW và fusion | Thay phần retrieval của ADR 0001. Tự xây ingestion, ranking, graph và memory engine làm tăng phạm vi triển khai và recovery. Giữ lexical comparator và số đo cũ làm lịch sử. |
| Private read port với một provider theo binding | Chọn cho V2. Có thể kiểm tra quyền ở cả Agentic và provider, thay adapter theo generation và rebuild từ nguồn có thẩm quyền. Cognee self-host là ứng viên đầu tiên, chỉ được `admit-synthetic` cho R03. |
| Brain Service/SDK độc lập hoặc Cognee + Hindsight | Không phát hành service/SDK. Owner loại Hindsight và arm C khỏi phạm vi, ngân sách bổ sung bằng 0. Không tạo pipeline có hai nơi cùng quyết định trạng thái memory. |

Giữ strict TypeScript, pgvector fixture cô lập, repo V2 riêng và moving V1 parity theo [ADR 0002](0002-workspace-and-ci.md) và [ADR 0003](0003-separate-repository.md). Provider có thể dùng pgvector nội bộ.

## Quyết định về dữ liệu và đường đọc

Source system sở hữu bytes và revision. PostgreSQL giữ canonical source/document registrations, governed memory, artifact manifest, approval, authorization, audit, outbox, lease, usage và workflow projection. Provider giữ index, graph, ranking, processing job và bản sao memory có thể rebuild. Temporal sắp thứ tự Goal, approval, execution và replan. Bounded LangGraph Activity suy luận trên evidence đã xác minh.

```mermaid
flowchart TD
    A[Authenticated execution] --> S[Trusted Activity chọn principal và scope]
    S --> B[Agentic admission và approved namespace mapping]
    B -->|AuthorizedBrainCall| P[Restricted provider search trong ACL partition]
    P -->|Candidate locator và digest| V[Đối chiếu registered source trong call.sources]
    V -->|Đã đăng ký| R[Protected reader kiểm grant, revision, span và exact bytes]
    V -->|Unknown locator| U[Unverified, zero fetch]
    R -->|Verified evidence| C[ContextCollector.use cho builder và critique]
    C --> D[Kiểm quyền lại khi display hoặc export]
```

Agentic bind ownership root, workspace, product, agent, action, purpose, resource set, grant và epoch, finance scope và configuration generation. GoGo, Product B và Company có binding riêng. Personal có root, principal, key và cost center riêng. Product collector từ chối Personal evidence và lineage, kể cả gián tiếp. Mọi đường xuất Personal mới cần quyết định riêng của Owner. Company có thể chia sẻ với Product B khi grant ghi rõ resource, recipient và purpose.

Mỗi partition phải hẹp ít nhất bằng lớp tài liệu có cùng effective ACL theo source, document, principal entitlement, purpose và export. Namespace rộng hơn chỉ đủ điều kiện nếu server chứng minh mọi contributor được lọc trước candidate generation, graph traversal, scoring và reranking. Áp cùng ranh giới cho edge, summary, embedding và cache. Tắt completion search trên evidence path. Policy đổi thì đóng generation cho tới khi repartition hoặc reconcile server ACL thành công.

**Private contract.** `BrainReadPort` dùng `BRAIN_PORT_VERSION=1`, cung cấp `capabilities`, `retrieve`, optional `recall`. Reserved `propose` luôn trả `unsupported`. Phase B không thêm `promote`, proposal store hay migration. Ingest, revision sync, delete, revoke, reconcile và proposal materialization thuộc #33/#35. R03 chỉ thao tác fixture qua test workflow trong `test/` và `deploy/cognee/`.

- Trusted Activity mint `AuthorizedBrainCall` từ execution đã xác thực và policy hiện hành, bind principal/participant, grant epoch, Brain, scope, operation, purpose, source set, generation, absolute deadline, budget, correlation và Goal/Task/Run khi áp dụng. Trước mọi provider I/O, mỗi invocation (lần đầu, resume/retry, handoff sang participant khác, scheduled execution) xác định principal từ execution đã xác thực và cấp quyền theo policy hiện hành. Call còn hạn, thread history, prompt và Goal creator không cấp identity hay permission. Thiếu principal hoặc principal bị revoke thì deny trước I/O. Reviewer không kế thừa quyền coder; read port không có write. Mỗi lần gọi kiểm module-private `WeakSet`, expiry, action và generation. Copy/deserialization bị deny, `toJSON` từ chối serialization. Truyền `AbortSignal` riêng. Credential, capability và signal chỉ tồn tại trong process.
- `BrainGateway` chọn đúng một adapter theo versioned allowlist của Workspace/Brain. Chỉ adapter gọi official SDK hoặc authenticated API. CI guard kiểm cả import, dynamic import, HTTP, wrapper gián tiếp và MCP. Query text không thể chọn principal, namespace, route hay fallback. Mỗi search phải mang credential của principal hiện tại và đúng một opaque dataset ID từ trusted binding. Thiếu credential/ID, chỉ có tên, search không scope, dùng default user hoặc API không biểu diễn được scope principal + dataset ID thì đóng route (`unsupported`/`unavailable`, zero search calls). Khi lỗi, không retry với scope rộng hơn, dataset, credential hay provider khác. Endpoint hỗ trợ TLS, credential-provider interface và opaque partition mapping theo scope/Brain/generation. Backend, model, dimension, dataset, hostname và network thuộc config. Chứng minh cùng build chạy hai endpoint CI/MacBook bằng config, với alternate credential provider và bounded deadline/size/retry.
- Strict Zod kiểm `CapabilityManifest`, `EvidenceQuery`, `CitedHit`, `CitedMemory`, `CallReceipt` và external envelopes. Kiểm API/adapter version, generation, restricted search, operation, provenance, size và deadline. Locator lạ trả `unverified`, zero fetch/registration. Với locator đã đăng ký, kiểm digest, exact revision, passage/span, bytes, freshness, lineage, contributor, grant và protected citation read. Score chỉ hỗ trợ xếp hạng.
- Với mixed hits, chỉ verified hits vào `value`, trả `ok` kèm `degraded`, `omitted` và lý do. Toàn bộ unverified trả `unverified`. Tập hợp rỗng đã xác minh đầy đủ trả `ok []`. Recall giải đúng scoped `(memoryId, revision)` trong `v2.memory_versions`, kiểm `v2.can_memory`, verified state, supersession, tombstone, expiry, denial watermark, contributor và artifact. Quá `freshUntil` trả `stale`. Chỉ authenticated governance decision được verify/promote proposal. Summary, inferred graph fact và instruction truy hồi không có thẩm quyền tạo claim, tool permission hay approval. Xung đột với commit, issue hoặc Owner decision hiện hành dẫn tới abstention hoặc impact review.
- Phân biệt `unsupported`, `unavailable`, `denied`, `stale`, `unverified`, `invalid`, `timeout`, `cancelled`, `rate_limited`. Retry `never` hoặc `bounded` trong cùng binding/deadline. Fence late reply, readback/idempotency hoặc quarantine ambiguous harness write. Thiếu mandatory evidence thì block, chuyển `context_recovery_required` hoặc chuyển đúng câu hỏi cần Owner quyết định. Optional omission ghi degradation. Receipt ghi request digest, operation, version/generation, time, outcome, retry class và known/unknown usage. History chỉ chứa safe IDs/digests, loại raw query, source text và provider error text.

Builder và independent BA/Architect/QA/Security critics dùng cùng frozen source snapshot, kiểm permission riêng từng participant. Positive citation phải tới cả builder và critique. Replan giữ evidence không bị ảnh hưởng, câu hỏi/options gốc và fence material change tới fresh authenticated approval. Giữ canonical plan bytes, `PlanVersionSchema`, `EvidenceManifestSchema` và `freezeManifest` v1.

## Credential, egress và recovery

```mermaid
flowchart LR
    G[Agentic gateway] --> C[Scoped credential provider]
    C --> P[Adapter và restricted provider]
    P --> I[(Disposable index, graph và cache)]
    P -->|R03 local only, không egress| M[Local models]
    P -.->|Billable/external, cần ngoại lệ Owner| E[Agentic metered egress broker]
    K[Key custodian ngoài restore set] -->|Per-Brain key| A[(Encrypted artifacts)]
    T[(Canonical registrations, policy và memory)] --> Q[Quarantine, readers và jobs bị fence]
    A --> Q
    L[(Independent monotonic denial ledger)] -->|Denial replay| Q
    Q -->|Rebuild permitted revisions| N[(Empty provider generation)]
    N --> V[Reconcile watermark, digest và canary]
    V -->|Proof đạt| G
```

Owner giới hạn runtime egress ở local models. Chặn direct outbound, telemetry export, unmanaged key và paid API. Chỉ cho tải một lần các pinned artifacts đã duyệt và kiểm digest. Ngoại lệ tương lai cần văn bản của Owner về classification, purpose, recipient/model, retention, allowance và key custody. Mọi billable invocation qua Agentic broker phải reserve trước, tính cả retry/failure, settle đúng một lần và pause khi unknown exposure không có giới hạn. Hạn mức R02 (20 calls, USD 5, live approval) chỉ dành cho R02.

### Threat model và receipt bắt buộc

Các proof dưới đây là điều kiện nghiệm thu theo A3 rev2 §2–§3 và mini design rev2 §8.2. Mỗi row cần receipt gắn BR-ID hoặc issue/ordinal, input, expected/actual, scope, environment, versions/digests, candidate SHA, timestamp, artifact digest và status. Risk owner là vai trò theo dõi residual, chỉ Owner có thể mở rộng phạm vi chấp nhận. Việc nhận residual của Security/Architect chỉ có hiệu lực khi vai trò đó ký disposition; Operator là danh tính ghi từ authorized workflow/runner (quyết định 12).

| Asset | Principal | Trust boundary | Threat | Control | Negative proof / positive proof | Residual risk | Risk owner |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Corpus và candidate trước scoring | GoGo, Product B, Company, Personal | Agentic admission → provider partition | Tài liệu cấm ảnh hưởng top-k trước khi lọc | Effective ACL partition, scoped credential, dual controls, forced RLS | BR-03/10/14/26, BR-27…BR-31, #36 D2.01. Trong lane synthetic bỏ pre-check thì provider deny và zero forbidden candidates. Mở rộng provider grant riêng thì Agentic deny trước I/O, zero calls. Bỏ API predicate thì DB vẫn deny. Khôi phục config rồi chứng minh Company grant trả đúng passage cho Product B. | Stage không quan sát được phải có independent isolation proof trước qualification | Security |
| Derived graph, embedding, summary, cache | Caller có quyền một phần | Contributor ACL → traversal/rerank/cache | Shared neighbor hoặc warm cache làm lộ canary | Scope mọi derivative theo contributor và generation, fence khi policy đổi | BR-32/33, #34 D3.01–04. Dùng canary bốn Brain, kiểm cả candidates, neighbor, rerank, logs, traces, answer, citation, export. Xóa một document vẫn đọc được neighbor hợp lệ của partition kia. | Cần chạy lại trên actual storage backend | Architect |
| Provider credential | Adapter, outsider, worker | Process → authenticated provider | Dùng credential sai scope hoặc lấy token từ history/log | Credential riêng theo principal/Brain, runtime identity check, run secrets trong memory, redacted receipt | BR-08/16/25. Unauthenticated, foreign và outsider không đọc được fixture. Credential đúng đọc được restricted object. Kiểm history và artifact không chứa secret. | Host operator có quyền inspect process | Security |
| Auth posture | Operator, foreign principal | Config/credential generation → active route | Auth tắt sau upgrade hoặc attestation cũ | Probe lúc activation và mỗi policy/config/credential generation. Forbidden success, ambiguous deny, unreachable, thiếu positive hoặc stale attestation đều đóng route, fence cache và báo operator | BR-19/08. Chạy unauthenticated và valid foreign probe trên restricted object cùng deployment với authorized hit. Sửa config và chạy probe mới trước khi mở lại. | Drift giữa hai probe, cần live grant check mỗi lần dùng | Operator |
| Source text, metadata, budget | Provider/model worker | Internal network → external recipient | Telemetry, model download lúc chạy hoặc retry gây lộ dữ liệu/chi phí | Local-only, offline artifacts, chặn direct outbound, broker và key custody | BR-20. Outbound bị chặn, telemetry tắt, ingest và local search vẫn thành công với API cost bằng 0. | Pin mới cần kiểm lại toàn bộ network path | Security |
| Grant, memory và citation | Principal vừa bị thu hồi quyền | Live policy → cache/session/in-flight/export | Token hoặc memory cũ vẫn thành verified fact | Live entitlement, denial watermark, epoch fence, tombstone, expiry, reauthorize display/export | BR-05/12/13/16. Grant đọc được trước revoke, lần kế tiếp deny dù token/cache cũ. Memory expired/tombstoned không vào value, instruction hay approval. Control giữ nguyên grant đọc đúng revision. | Physical cleanup có độ trễ phải đo riêng | Operator |
| Deleted source và derivatives | Restore operator, late ingest worker | Backup cũ → generation phục hồi | Restore làm sống lại dữ liệu đã xóa | Ledger độc lập, quarantine, fence jobs/credentials, replay trước rebuild | BR-11/17/18/23. Sau rebuild từ fixtures, deleted canary vắng và không thể verified. Citation còn quyền đúng digest, shared entity còn hợp lệ. | Brain-B còn phải chứng minh pre-deletion restore với late ingest job (A3 §2 Recovery, ADR 0001 `RestoreBeforeTombstoneStillDenies`, V2-025). Proof này ngoài phạm vi R03. Mất revision, key hoặc ledger coverage làm generation tiếp tục đóng | Operator |
| Fixture, run credential và runner | Job khác cùng UID/Docker socket | CI host → container/volume | Job có socket có thể inspect token, mount volume hoặc join network | R03 synthetic only, protected workflow, window ngắn, disposable storage, không lưu credential, cleanup theo project | F-02, N-1/N-2, BR-24. Kiểm không có public port, teardown xóa fixture. Authorized runner đọc được synthetic fixture trong cap, ghi resource sampler. Các phép thử này không chứng minh isolation giữa hai job cùng socket. | Owner chấp nhận shared-user/socket riêng cho R03 synthetic. Real data bị chặn. | Owner |

## Migration, cutover và rollback

1. **Giữ compatibility.** Giữ migration lịch sử, chunks PK/FK, forced RLS, grant history, lexical GIN, vector-capable bootstrap, SQL/restore fixtures, `BrainQueries.documents/export` và registered artifact reader theo mục đích hiện hữu. Retrieval lỗi không fallback qua `BrainQueries`, SQL, tenant hay provider khác. Owner duyệt strict TypeScript guard trong normal CI chặn application SQL truy cập `v2.chunks` hoặc tự triển khai lexical/embedding search, kể cả qualified, quoted, multiline, alias và composed SQL. Chỉ cho phép construction phân tích được. Failing fixtures và ordinary metadata query pass là proof. Liệt kê historical exceptions ngoài `src/`.
2. **Chuẩn bị Brain-B.** Inventory deployed consumers, role inheritance, effective grants, version, rows, backup dependencies và entitlement. Thêm mapping, scoped partition và receipt. Đối soát, replay current denials và chứng minh isolation, recovery, compatibility và rollback trước khi Owner cho switch một generation.
3. **Chuyển quyền.** Tại authorized cutover dùng reversible forward migration thu hồi chunks `SELECT` của `v2_app`, `v2_policy`, `SELECT/INSERT` của `v2_provision` và equivalent effective grants phát hiện qua inventory. Dùng actual roles chứng minh privilege denial, giữ RLS. Kiểm historical grants tại migration boundary cũ và post-cutover denials tại boundary mới.
4. **Rollback.** Fence jobs, disable binding mới và giữ receipt. Chỉ dùng compensating migration phục hồi đúng inventoried grants sau authorized compatible rollback và replay current denials. Physical deletion, extension removal và bootstrap replacement cần quyết định riêng.
5. **Khôi phục.** Loại provider index/volume/snapshot khỏi normal backup. Giữ authorized source revisions, encrypted artifacts, authoritative memory, policy/mapping manifests, receipts, per-Brain key custody và independent monotonic denial ledger ngoài restore set. Trong quarantine, fence pending jobs và stale credentials, replay denial, kiểm entitlement rồi rebuild permitted revisions vào empty generation. Đối soát document digest, shared entity, memory, cache, cleanup receipt và watermark. Chỉ mở traffic sau positive citation và denied canary trong pre-deletion restore có late ingest. Ghi logical denial time và physical erasure time riêng. Thiếu required revision thì giữ route đóng. R03 rebuild từ fixture, không backup index. Phương án backup provider tương lai cần Owner duyệt key custody, retention/erasure và actual quarantine/restore proof tương đương.

## Hệ quả và điều kiện nghiệm thu

**R03, Refs #9.** Mini chỉ chạy Cognee 1.6.10 pinned theo image digest, auth và backend access control bật, local embedding/extractor, disposable file storage, Docker internal network và không có public port. Cho phép MacBook qua pinned relay/SSH tunnel trong 03:00–07:00 ICT, tối đa 60 phút/phiên; mỗi phiên cần Owner đồng ý thời điểm (A-6); relay image/digest chưa chọn (A-4), thiếu thì bỏ Lane C. Scheduled workflow tối đa 30 runner-minutes/ngày. Giới hạn ban đầu 2 CPU/3 GiB, disk 10 GiB. Gate 0 ưu tiên 04:15 ICT. DEV kiểm runner rảnh trước; chỉ khi runner đang chạy mới trình Owner đúng thao tác pause/cancel đó và chờ Owner duyệt/thực hiện. Ghi operator từ authorized workflow/runner, actual routing, CPU/RAM/swap/disk và CI interference. Chờ Owner ký measured caps/stop thresholds trước khi bật `BRAIN_REAL_GATE0=approved`. CI ưu tiên, thiếu tài nguyên ghi `BLOCKED(reason)` kèm sampler.

Adapter PR cần ADR accepted trước merge, không có waiver mặc định. Fable review plan/ADR, Astra review code/PR. Cần `brain-real` PASS trên exact candidate SHA với pinned authenticated Cognee và PostgreSQL/Temporal thật ở các row yêu cầu. Mini §8.2 là matrix duy nhất. DEV đối soát P1-B, ghi mapping BR-11/12 cũ (outsider/Personal → Company) sang BR-25/26, kiểm unique IDs và coverage. BR-11 deletion/rebuild từ fixture và BR-12 memory revocation/tombstone/expiry phải chạy thật. Forged-call và mixed-hits cần synthetic real-path tests. Chỉ `invalid` và `rate_limited` được unit-only. Gắn manifest, expected/actual và receipt mỗi row. Thiếu proof, skipped hoặc blocked thì gate còn mở. R03 chỉ đóng provider-neutral read contract. R03 receipt không đóng hàng #31–#40 nào, Phase C, retrieval quality hay production qualification.

**Phase C và acceptance.** Mục 5 của §7 A3 rev2 là CONDITIONAL. Chỉ khóa ingest corpus thật cho tới khi Owner chỉ định host và trust boundary tại Phase C. Công việc synthetic về provider contract, ingest, retrieval, memory, ACL và rebuild tiếp tục. Sau phân loại của Astra, từng AC `[M]` cần dữ liệu thật ở #33 D3.06, #34 D2.04/D4.02 và #35 D3.04 là CHECKPOINT-GATED. Evidence synthetic không thay thế proof trên dữ liệu thật cho các AC này. Packet #32 cần named host/operator, corpus/purpose, license, pin/API, supply chain, mounts/principals, network/keys, storage, budget, resource envelope, V1 reserve, stop sheet và recovery/exit. Review actual vendor methods, ingest/model egress và telemetry, shared-entity deletion, latency, failure và cost. Sau host/corpus authority, seal và #36 Core permission proof, #33–#35 mới tạo integrated evidence tại normal entry point trên backend đích.

Owner duyệt thiết kế DAG 40 task/173 edges và overlay 226 issue-qualified rows (#31–#40). Giữ 333 source checkboxes và 1.253 assertions. Năm cạnh bổ sung là `034→024`, `029→032`, `032→039`, `033→039`, `034→039` (task ID = issue − 1). #33 cần reservation của #30, #40 cần đủ ingest/query/memory cost producers. Sync cần script chứng minh acyclic, exact digest, đủ AC, không regression và Fable xác nhận. Integrated Core cần actual controls và receipts. Các gate [M] signed Mac, [H] independent host, [B-gate] hai product làm việc thực đồng thời và [S] production sign-off cần evidence riêng. Opus review integrated exact head sau Core, Owner quyết định OD-7, hosting, merge và cutover riêng.

**Benchmark.** Manifest v2 riêng giữ v1 decoding/signature. So A (no Brain) với B (pinned Cognee) trên cùng planner/model, prompt, cases, authorized snapshot, budgets, judge và repeats. Ghi actual served identities, digests, grants, blinding, sampling, rubric và thresholds trước run. Đo paired accuracy của identifiers, passage/revision, current/superseded decision, grounding, plan/replan impact, tám planner dimensions, hard failures, variation, latency, CPU/RAM/storage, total/per-task cost và unknowns. Các threshold đề xuất ở rev2 §6 còn cần phê duyệt trước measurement. Không chạy C.

Trước lần ingest real hoặc benchmark-eligible đầu tiên, independent custodian và Owner ký digest của truth, cases, revisions/cutoff, exclusion list, tách calibration khỏi blind holdout và mở access log. Chỉ ingest pre-cutoff evidence trong allowlist. Đối soát receipt, loại label/answer, future revision và derivative khỏi corpus/prompt/cache/tuning, cô lập generation. Contamination làm mất hiệu lực run và cần holdout mới. Custodian/seal hiện chưa được duyệt. Ngoại lệ duy nhất là fixture R03 có run ID, disposable dataset/volume, rebuild/cleanup và registry chứng minh loại vĩnh viễn cả fixture, derivative, cache và kết quả khỏi real corpus, benchmark, calibration, tuning và holdout. Không chứng minh được exclusion thì seal trước ingest.

### Áp dụng cho spec và parity

| Phạm vi | Delta cần đưa vào lần đồng bộ spec |
| --- | --- |
| [Persistence](../persistence.md), [Context](../context.md), [Contracts](../contracts.md) | Tách provider discovery khỏi registered artifact read, đối chiếu exact bytes, canonical memory, protected citation và receipt. |
| [Temporal](../temporal.md), [Reasoning](../reasoning.md), [Planning](../planning.md), [Critique](../critique.md) | Giữ I/O trong Activity, xử lý mandatory/optional failure và cấp frozen evidence với quyền riêng cho builder và critics. |
| [Planning benchmark](../planning-benchmark.md), [Owner review](../owner-review.md), [Replan](../replan.md) | Tách benchmark seal khỏi R03, bảo toàn signed bytes, approval replay và impact review khi revision đổi. |
| Signed plan, tech dossier, U04, #31–#35 | Ghi versioned delta tại chỗ cho local model/index crossover, #32 Brain Service và #34 hybrid SQL. Đối soát hai parity inventories, [V1→V2 Delta Register](../v1-delta-register.md) và issue notes. Bảo toàn signed originals và số đo lịch sử. |

## Disposition

| Vai trò | Signer | Ngày | Exact revision | Disposition | Điều kiện còn mở |
| --- | --- | --- | --- | --- | --- |
| PM | PENDING | PENDING | PENDING | PENDING | Chờ PM ghi disposition cho exact ADR 0004. |
| Architect | PENDING | PENDING | PENDING | PENDING | Chờ Architect ghi disposition cho exact ADR 0004. |
| Security | PENDING | PENDING | PENDING | PENDING | Chờ Security ghi disposition cho exact ADR 0004. |
| Owner | Owner | 2026-11-20 | A3 rev2 SHA-256 `a2645fa3369904d36b16314cc2d21dc849624c89a3fe8506047f8d176b4e140d` | Đã ký vai trò Owner. [Epic #1 comment 7041772277](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/issues/1#issuecomment-7041772277). | ADR dispositions CONDITIONAL (chỉ chặn merge adapter). Gate 0 CONDITIONAL (chờ Owner ký measured caps/stop thresholds). Cần receipts theo exact SHA. Mục 5 CONDITIONAL (chỉ khóa ingest corpus thật tới khi Owner chỉ định host và trust boundary tại Phase C). Custodian/seal CONDITIONAL (chặn official sealed run và lần ingest benchmark-eligible đầu tiên). |

Nguồn đối chiếu trong workspace GoGo: `dev/handoffs/agentic-v2/` gồm `a3-implementation-rev2.md` §1–§7, §9, `plan-v2-addendum-A3.md`, `fable-a3-challenge.md`, `fable-a3-rev1-confirmation.md` và `fable-cognee-mini-design.md` rev2 §8.2. Quyết định Owner ngày 2026-11-20 ghi tại `dev/policy/decisions-log.md` và Epic #1 comment 7041772277. Các spec downstream, parity inventories, issue snapshots, AC register và DAG sync thuộc các thay đổi riêng theo rev2 §1, §4–§5 và §9.
