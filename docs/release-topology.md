# G7 · Topology và lưu giữ trên Mac

**AC** `#26:Production topology and disaster recovery gates (P0) / 1.01`. Baseline tabletop `866b49c5392caaa6d7f482b8d1dbd2e00132b9bb`. Đây là sơ đồ triển khai ứng viên trên một Mac, dựa trên các pin và ràng buộc trong repo. Operator ghi nhận manifest đã triển khai, máy, data root, version và digest thực tế trước khi dùng sơ đồ cho quyết định release.

## Persistence và failure domain

| Thành phần trên Mac ứng viên | Dữ liệu và pin cần đối chiếu | Cùng mất khi Mac mất |
| --- | --- | --- |
| PostgreSQL ứng dụng V2 | Database riêng cho Goal, inbox/outbox, approvals, effect receipts, Brain metadata và projection. Pin fixture `pgvector/pgvector:0.8.1-pg17` kèm digest. Ghi cả ledger checksum của migration trên deployment. [Pin PostgreSQL](../test/integration/pg-fixture.ts) · [Persistence](persistence.md#bootstrap-and-migrations) | Mất truy cập vào dữ liệu và admission của mọi Goal dùng instance này. |
| Temporal | Hai database và login riêng cho persistence và visibility. Server và admin-tools cùng pin `1.32.2` kèm digest. Ghi schema version, namespace và worker build ID. [Pin Temporal](../src/temporal/topology.ts) · [Topology Temporal](temporal.md#topology-and-entry-points) | History và visibility cùng mất truy cập nếu nằm trên Mac. Tách database, login hay queue vẫn chung failure domain. |
| Gateway, control worker, reasoning worker và execution runtime đồng vị trí | Gateway ghi command vào PostgreSQL rồi đánh thức Temporal. Worker build ID trỏ artifact thực chạy. Local scratch/worktree và process state cần kiểm kê riêng, cùng các lease và effect receipt bền vững. [Temporal](temporal.md#history-compatible-workers-and-recovery) · [Effect fences](persistence.md#service-boundaries-and-signals) | Gateway và các worker trên Mac cùng ngừng. Effect ở hệ thống ngoài có thể đã xảy ra và cần readback. |
| Denial custody, Brain keys và encrypted artifacts | Ghi nơi đặt authoritative denial journal, high-water witness, key references và artifact inventory. Log/witness, signing key và per-Brain wrapped keys nằm ngoài bộ restore PostgreSQL/Temporal. [Custody](persistence.md#restore-custody-and-erasure) | Mọi bản đặt trên Mac hoặc volume cùng host đều cùng mất. Cần bản mã hóa độc lập và custody đã kiểm chứng để khôi phục. |
| Cognee R03 trên Mac mini | Compose cho synthetic test, có manifest riêng. Provider index dựng lại từ nguồn có authority, encrypted artifacts và policy/mapping đã đối soát. [R03 Compose](../deploy/cognee/compose.yml) · [R03 manifest](../deploy/cognee/br18-manifest.json) · [Brain ADR](adr/0004-brain-provider.md) | Container, dữ liệu thử và index đồng vị trí cùng mất. R03 chỉ cung cấp pin cho môi trường test. |

Dùng data root riêng và service names dưới `vn.gogo.agentic.v2.*`. Đối chiếu port loopback và V1 reserve trước khi bật dịch vụ đồng vị trí. Ghi cả failure domain của bản backup và nơi giữ keys vào deployment manifest. [Baseline Mac](temporal.md#topology-and-entry-points)

## Worker, queue và credential references

Tách namespace theo `environmentId`. Với từng scope đầy đủ gồm organization hoặc personal domain, workspace và product, lấy queue từ `workflowQueues(environmentId, scope)`. Gateway start workflow trên control queue. Control worker poll `v2-<hash>-goal-v1`, reasoning worker poll `v2-<hash>-reasoning-v1`. Execution dùng admission và lease đã được kiểm tra, còn hai queue này dành cho Temporal control và reasoning. Operator ghi namespace, hai queue, role và build ID thực tế vào manifest. [Queue derivation](../src/temporal/wire.ts) · [Worker binding](../src/temporal/worker.ts) · [Gateway binding](../src/temporal/ingress.ts)

| Môi trường | Binding cần xác nhận trước khi poll |
| --- | --- |
| Tabletop offline | Đọc binding từ snapshot. Không poll. |
| CI / DEV cô lập | Dùng namespace, environment và scoped queue riêng của topology test. App login chịu RLS, Temporal dùng login riêng. [Fixture](../test/integration/temporal-topology.ts) |
| GoGo hoặc Product B trên Mac ứng viên | Mỗi environment có namespace riêng. Hai product có scope và queue riêng ngay cả khi cùng environment. Giữ V1 poller và V1 credential ngoài V2. Binding triển khai và chạy đồng thời GoGo/B **BLOCKED**. |

Gateway và workers dùng cấu hình được version từ SSM `/gogo-agentic/runtime-config` và scoped secret references. Ghi reference, version, reader role và digest cấu hình đã áp dụng. Tách app runtime, Temporal persistence/visibility, migration/provision và recovery. Bọc Brain keys và giao signing key cho custodian riêng. Không đưa secret value vào manifest hoặc receipt. [Runtime configuration](adr/0001-v2-architecture.md#5-two-document-runtime-configuration) · [PostgreSQL roles](persistence.md#bootstrap-and-migrations)

## Backup, restore và người chịu trách nhiệm

| Chủ trì | Backup → restore target | Evidence cần giao |
| --- | --- | --- |
| Persistence operator và Temporal operator | Encrypted app DB + Temporal persistence/visibility → các database tương ứng ở target cô lập, credential recovery riêng, phục hồi cùng watermark. | Snapshot/restore ID, source và target, app/Temporal watermark, SHA/build, image/schema/ledger digest, scoped counts/digests và command/effect sequence. |
| Backup custodian và key custodian do Owner chỉ định | Bản encrypted độc lập, denial log/witness và key custody ngoài bộ backup → recovery target và key resolver đã duyệt. | Backup manifest, chứng thực ciphertext, journal sequence/hash, witness và denial replay receipt, khả năng unwrap theo scope. |
| Execution operator và data owner | Đối soát effects với hệ thống đích, reconcile leases/epochs. Khôi phục authorized artifacts rồi rebuild indexes. | Remote receipt hoặc bằng chứng absence, trạng thái quarantine, artifact digest, kiểm tra quyền đọc/export và restore receipt trước mở admission. |
| Owner | Duyệt named operators/custodians, nơi giữ bản độc lập, retention/erasure, RTO/RPO và thời điểm mở admission. | Quyết định và receipt của diễn tập tại target đã duyệt. |

Lưu audit, plan approvals và history dưới dạng IDs, hashes và control facts. Theo dõi protected derivatives trong inventory để deny, purge hoặc rebuild theo lineage. Custodian xác minh expiry của bản backup mã hóa theo retention đã duyệt. [Retention và erasure](persistence.md#restore-custody-and-erasure)

| Target cần Owner duyệt | Giá trị |
| --- | --- |
| Backup interval | |
| Retention của bản backup / audit | |
| Erasure period | |
| OD-7 / SLO | |
| RTO / RPO trên Mac | |
| Independent-host RTO / RPO | |

Receipt deployment, backup và restore áp dụng cho release: chưa có receipt. Backup/restore thực tế, target retention, GoGo/B, independent-host DR và release sign-off đều **BLOCKED** trong tabletop. [Restore runbook](persistence.md#restore-custody-and-erasure) · [Copied-state rehearsal #205](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/pull/205)
