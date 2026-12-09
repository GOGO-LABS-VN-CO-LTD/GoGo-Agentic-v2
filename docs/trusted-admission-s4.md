# Trusted admission S4 · Rehearsal trên GitHub Actions

**Refs #82.** Bản triển khai cục bộ dựa trên `87ef996` (S3 #97, producer binding theo event #105). Harness thu evidence ở chế độ shadow. Trước S4b, `develop` yêu cầu `v2` từ GitHub Actions và `trusted-admission/develop` từ App `gogo-admission`. Các finding CI-62-01 và CI-71-01 vẫn **OPEN**.

## Chạy harness

Workflow **Trusted admission S4 shadow evidence** được dispatch từ protected `develop` sau khi bản đã review có trên nhánh đó. Workflow đọc Git, Actions và Checks bằng job token read-only, dùng đúng `github.workflow_sha` và ghi artifact `admission-e2e-<attempt>/manifest.json`. Giữ artifact, run URL và log trong hồ sơ nghiệm thu trước khi hết retention. `app_ready=false` là mặc định. Khi yêu cầu scenario `app` ở trạng thái đó, manifest và job summary ghi **NOT RUN**. Harness chạy không cần signing environment. App write chỉ đi qua publisher đang có.

### Fixture PR

Tạo mỗi fixture từ một protected base riêng và ghi commit base, SHA head, merge base, `git diff --binary <merge-base> <head>` và SHA-256 của patch. Giữ nguyên head khi so baseline và control mới. Dùng PR cùng repository với các thay đổi vô hại dưới đây. Fixture catalog trong [e2e-fixtures.ts](../tools/trusted-admission/e2e-fixtures.ts) là oracle cho path và scope. Roster của từng scope được harness đọc từ `tools/trusted-admission/policy.json` của revision protected (`selectRoster`), catalog không giữ danh sách shard.

| Fixture | Thay đổi trên file có sẵn | Legacy CI dự kiến | Trusted executor dự kiến |
| --- | --- | --- | --- |
| `adr` | Sửa một đoạn văn thuần UTF-8 trong `docs/adr/0002-workspace-and-ci.md` | `v2` skipped, shard matrix skipped, `integration` success do scope | `none`, 3 coordinator jobs, 0 proof |
| `readme` | Sửa một đoạn văn trong `README.md` ở gốc repo | `v2` success, shard matrix skipped, `integration` success do scope | `v2`, đúng 1 proof cho `v2`; cần guest image đã pin |
| `mixed` | Sửa đoạn ADR trên và thêm một comment thường trong `src/contracts/admission.ts` | `v2` và mọi shard chạy | `full`, một proof ID phân biệt cho mỗi gate của roster protected |
| `runtime-rename` | Đổi `src/contracts/admission.ts` thành `docs/trusted-admission-runtime-fixture.md` trên fixture PR dùng riêng cho phép đo | Cả path xóa runtime và path thêm Markdown tạo scope `full` | Chỉ chạy `scope`; exact hai path, `policyChanged=false`, roster `full` |
| `policy-edit` | Chỉ đổi whitespace hợp lệ trong `tools/trusted-admission/policy.json` | `v2` và mọi shard chạy; policy digest đổi | `full`, `policyChanged=true`; không có approval thì App check phải deny |

Roster ở `87ef996` (policy version 2) gồm `v2` và 6 shard là PostgreSQL, Temporal lifecycle, Temporal workflow, Temporal Brain, launcher và G5 stop, tức 7 gate. Con số này chỉ để đọc: harness lấy roster từ `policy.json` protected, nên thêm hay bớt shard trong policy đổi luôn kỳ vọng của `receipt` và `aggregate-only`. Rev 2 mô tả 4 shard ban đầu. Case M1 chỉ chạy một shard vẫn thiếu các shard còn lại của policy hiện tại. Giữ policy thực tế trong evidence.

Executor bật `fail-fast` cho matrix `suite`. Slot đầu tiên đỏ sẽ kích hoạt huỷ các slot đang chạy hoặc đang chờ. Khi run đỏ kết thúc, publisher xác thực request từ controller protected để báo check đỏ, kể cả khi chưa có slot nào xanh. Receipt vẫn cần đủ gate xanh trên đúng candidate SHA.

**Scope `none` hẹp hơn "mọi file Markdown".** Chỉ ba nhóm sau bỏ qua roster: file `*.md` ở gốc repo trừ `README.md`, mọi `*.md` dưới `docs/adr/`, và mọi `*.md` dưới `dev/`. `README.md` ở gốc, `docs/README.md` và các file Markdown khác dưới `docs/` là scope `v2`, nên executor chạy gate `v2` trong guest và cần guest image đã pin (đo trên PR #106, 2026-11-22). Khi chọn file cho fixture `adr` hoặc cho một PR "chỉ đổi doc", dùng đúng một trong ba nhóm trên và xác nhận bằng scenario `scope`. Các ca ADR thêm/xóa, mode executable, symlink và blob không hợp lệ có regression Git riêng.

1. Mở Ready PR vào `develop` để kích hoạt controller. Nếu cần baseline legacy, lấy run `CI` khi PR còn Draft, có label `ci:integration`, trên cùng head và base trước khi chuyển sang Ready. Theo #274, Draft PR vào `develop` không có label này sẽ skip toàn bộ job `CI`, kể cả aggregate `integration`, và không dùng runner. Có label thì CI chạy theo path scope hiện có. Gắn label có hiệu lực từ lần push sau. Để chạy full CI ngay, dùng `workflow_dispatch` trên nhánh PR. Ready PR vẫn dùng roster của trusted admission. Giữ `develop` ổn định qua toàn bộ chain. Với PR đã mở, dùng một event `reopened` hoặc `edited` hợp lệ để lấy request mới và kiểm exact head. Lưu run/attempt của controller, executor, observe, publisher và legacy CI nếu có. Rerun riêng executor không tạo proof mới.
2. Chạy `scope` cho cả năm fixture. Kiểm exact path, expected `policyChanged`, scope và protected roster. Đây là phép kiểm được cả khi guest image pin còn `null`.
3. Chạy `receipt` với run ID của executor. Nó gọi lại `verifyExecution` trên GitHub, đọc manifest theo đúng producer/attempt, kiểm Jobs API, từng host gate, roster và chính SHA của fixture. Chỉ `adr` (scope `none`) chạy được trước khi pin guest image. `readme` (scope `v2`) và `mixed` cần guest image đã được duyệt và pin theo policy.
4. Chạy `aggregate-only` cho `mixed` với hai protected executor run trên cùng PR, head và base. `control_run` phải có receipt được verifier xác thực với đủ roster. `incomplete_run` phải có ít nhất một gate thành công với record trỏ đúng request của fixture và bị verifier từ chối vì thiếu host gate hoặc gate record không khớp (`Missing successful host gate` hoặc `Executor gate artifact binding mismatch`). Ca này cần guest image đã pin để có thể thu gate record. Với Ready PR vào `develop`, có thể bỏ `evidence_run`. Nếu cần đối chứng legacy trên `develop`, truyền run `CI` xanh của Draft PR có label `ci:integration` trên cùng head và base, với đủ integration shards. Với `master`, vẫn truyền legacy run. Khi có legacy run, harness kiểm producer, PR, target, base, từng gate và aggregate `integration`, rồi xác nhận verifier từ chối run đó.
5. Chạy `timeout`. Job canary vô hại có `timeout-minutes: 1`, thời gian chờ 180 giây và completion marker riêng. PASS tự động cần job `timed_out`, bước chờ bị ngắt và marker không thành công. Nếu API chỉ báo `cancelled`, manifest ghi **NEEDS LOG**. Kiểm job log của GitHub có xác nhận job chạm timeout trước khi tính ca này PASS. Workflow có thể đỏ do canary. Phép này xác nhận timeout trên hosted runner. Recovery của publisher sau khi bị kill cần nghiệm thu riêng có journal thật.
6. Với `master`, dùng `Trusted admission request` ở ref `develop`, truyền `pull_request` và `candidate_sha` của PR mở vào `master`. Controller lấy protected master tip từ GitHub, so target policy digest với protected develop, rồi chuyển request cho executor. Chạy lại các phép đọc với `branch=master`. Từ chối nếu PR retarget, head/base thay đổi hoặc policy hai nhánh lệch. Local tracking ref `origin/master` tại thời điểm triển khai là `08828ed` và chỉ có README cùng gitignore. Cần Owner/SA xác nhận đường bootstrap policy tương đương trước khi kỳ vọng positive master. PR trigger thường dùng cho `develop`, đường `master` của S4 là dispatch.

```bash
# Điền PR, exact head và các executor run ID của fixture.
gh workflow run trusted-admission-e2e.yml --ref develop \
  -f scenario=scope -f fixture=adr -f branch=develop -f pull_request="$pr" -f candidate_sha="$head"
gh workflow run trusted-admission-e2e.yml --ref develop \
  -f scenario=receipt -f fixture=adr -f branch=develop -f pull_request="$pr" -f candidate_sha="$head" -f evidence_run="$executor"
gh workflow run trusted-admission-e2e.yml --ref develop \
  -f scenario=aggregate-only -f fixture=mixed -f branch=develop -f pull_request="$pr" -f candidate_sha="$head" \
  -f incomplete_run="$incomplete" -f control_run="$control"
gh workflow run trusted-admission-e2e.yml --ref develop -f scenario=timeout
gh run download "$run" --name "admission-e2e-$attempt" --dir "$evidence_dir"
```

### Sau S3 checkpoint

Dùng fixture và nhánh thử Owner đã duyệt. Giữ một bản chụp cho mỗi mốc và ghi exact PR, head, base, App ID, check ID, generation và UTC. Khi kiểm trên nhánh thử, đối chiếu SHA mà GitHub thực sự dùng trong merge box. Nếu dùng một PR thử khác trên cùng head để quan sát branch rule, giữ cả hai PR ID, hai base SHA và test merge SHA trong evidence.

- `scenario=app`, `app_ready=true`, `app_expected=success` xác minh nguồn App được pin trong policy, exact subject, proof IDs từ executor thật, approval còn hiệu lực khi cần và canonical read-back. Khi kiểm revoke cùng SHA, dùng `app_expected=failure` kèm `prior_run` của snapshot success để xác nhận PATCH đổi conclusion trên cùng ID.
- Khi kiểm expiry cùng SHA, dùng `app_expected=expiry` kèm `prior_run` của snapshot success đã xác thực trên protected `develop`. Harness yêu cầu cùng repo, PR, target, SHA, App và canonical ID. Journal phải giữ cả hai generation liên tiếp và sweep đã hoàn tất với reason `approval deadline reached` tại hoặc sau `invalidateBy`. Ledger phải giữ approval gốc, không có revoke hay approval thay thế. Receipt giữ cả `invalidateBy` và `expiresAt`. Policy hiện hành đặt `invalidateBy` sớm hơn `expiresAt` 120 phút.
- Publisher trên protected `develop` lên lịch sweep `develop` rồi `master` mỗi giờ tại phút `:07` UTC theo quyết định Owner ngày 2026-12-01. Từ `invalidateBy` tới tick kế tiếp theo cấu hình tối đa 60 phút. Cửa sổ dự kiến là tối đa khoảng 60 phút cộng GitHub schedule jitter. Để hạ trước `expiresAt`, tổng jitter, thời gian chờ writer queue và xử lý phải nằm trong phần còn lại của biên 120 phút. Lịch 3 giờ của #401 chờ quyết định về cơ chế bảo đảm expiry. Với `invalidateBy` lúc 00:08 UTC, approval hết hạn lúc 02:08 UTC và tick 03:07 đến muộn 59 phút. Job `report-sweep-failure` ghi job summary và trả trạng thái failure nếu job `publish` của lượt đã khởi tạo bị lỗi, bị bỏ qua hoặc bị hủy. Nếu GitHub bỏ cả lượt, workflow không có run để phát tín hiệu. SLA tối đa end-to-end và merge-time enforcement vẫn **BLOCKED**. Receipt live cần event `schedule` tự chạy, cùng SHA và canonical check ID, `invalidateBy`, timestamp đọc lại `failure` và journal generation. Owner dispatch `operation=sweep` để recovery. [GitHub Actions schedule](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)
- Với fixture `policy-edit`, truyền thêm `fixture=policy-edit` và `app_expected=failure`. Harness yêu cầu exact path, scope `full`, `policyChanged=true`, evaluation/executor được giữ trong decision, và reason đúng `policy change: no Owner approval`.
- Khi có cặp check cùng tên từ App trên nhánh thử, dùng `app_expected=newest-failed` để kiểm trạng thái cũ success, trạng thái mới failure, thứ tự ID và API `filter=latest`. Owner ghi thêm source App đã pin, kết quả branch rule và trạng thái ref sau phép kiểm. Sau reconcile, dùng `prior_run` của snapshot có duplicate để kiểm bản cũ được đổi tên và `external_id=retired`. Positive control dùng một canonical success duy nhất. Checks API read-back và branch protection là hai phép đo riêng.
  - Đo ngay khi dispatch `duplicate-fixture` hoàn tất. Từ lúc dispatch đến khi chụp xong snapshot và merge box, giữ tip `develop` cố định, tránh merge vào `develop` và tránh mọi sweep. Trước khi đo, đọc khối `schedule` trong `.github/workflows/trusted-admission-publish.yml` trên `develop` tại thời điểm đo và tránh mọi khung cron ở đó (không dựa vào danh sách phút cố định). Khi đã có B, một lần push lên `develop` hoặc sweep có thể hạ A xuống `failure` vì có hai canonical check, làm mất điều kiện `A success`. Nếu A đã bị hạ, dùng SHA fixture mới.
  - Nếu publisher đã ghi `intent` nhưng binding bị lệch trước khi POST B, ví dụ tip `develop` đã đổi, SHA đó sẽ ở trạng thái `BLOCKED`. Retry cùng SHA chỉ có thể xác nhận B đã tồn tại. Tạo commit mới cho PR fixture, đợi canonical A của SHA mới thành công rồi dispatch lại với SHA mới.
- Để kiểm creation order của journal, chụp `operations` bằng `scenario=app` sau từng dispatch đã hoàn tất trên cùng SHA. Đối chiếu với run ID và UTC của dispatch từ Actions. Mỗi ID mới ở snapshot sau phải lớn hơn mọi ID đã thấy trong snapshot trước. Kiểm đủ intent, snapshot và done theo từng op ID và lặp qua hai writer được queue. Đây là phép kiểm thứ tự tạo độc lập với `filter=latest`.
- Khi SA đã duyệt rehearsal timeout của publisher, giữ run/attempt/job ID thực bị timeout, intent check ID đã tạo trước khi dừng, lease deadline, read-back của canonical, lần kế tiếp và `done.reconciled` khớp đúng op ID. So UTC của từng mốc và chứng minh hạ trạng thái trước khi writer kế tiếp có thể nâng. Intent đủ điều kiện recovery sau 13 phút. Canary không mang App xác minh hành vi timeout của GitHub độc lập với mốc này.
- Với A2/A3, giữ branch rule và App pin đang có hiệu lực trên nhánh thử. Ghi lại revoke, expiry, invalidator offline/trễ, completion đến muộn hoặc lặp, policy đổi ở cùng SHA, và lần merge gửi trước nhưng GitHub xử lý sau deadline. Ghi timestamp tại GitHub, check IDs, merge request/result và branch ref trước/sau. Đo riêng UI, API và auto-merge/merge queue nếu những đường này được bật. Bằng chứng phải xác định được đường bị khóa hoặc chặn ở thời điểm cập nhật ref. Nếu chưa có điểm kiểm authorization ở thời điểm đó, ghi **BLOCKED** và giữ O-3 đóng.

```bash
repo=GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2
publish() {
  gh workflow run trusted-admission-publish.yml -R "$repo" --ref develop "$@"
}

app_snapshot() {
  gh workflow run trusted-admission-e2e.yml -R "$repo" --ref develop \
    -f scenario=app -f branch=develop -f pull_request="$pr" \
    -f candidate_sha="$head" -f app_ready=true "$@"
}

publish -f operation=approve -f target=develop -f kind=ci-policy \
  -f pull_request="$pr" -f candidate_sha="$head" -f scope=full \
  -f proposed_digest="$digest" -f review_ref="$review" -f ttl_hours=3
# Once the canonical check is green, save the successful snapshot run ID as success_snapshot.
app_snapshot -f app_expected=success
# At or after invalidateBy on the same PR and SHA, with no revoke.
publish -f operation=sweep -f target=develop
# After sweep completes.
app_snapshot -f app_expected=expiry -f prior_run="$success_snapshot"
# Set pr/head to the approved duplicate-check fixture.
publish -f operation=duplicate-fixture -f target=develop -f pull_request="$pr" -f candidate_sha="$head"
# Snapshot immediately after dispatch completes, before any develop push or sweep.
app_snapshot -f app_expected=newest-failed
```

### Evidence cho V2-002 · Refs #3

| AC ID | Evidence | Trạng thái |
| --- | --- | --- |
| `#3:Acceptance criteria / 1.04` | Cần workload V2 tương thích trên lane Mac được phép, cùng exact SHA, runner/lane, Node/npm, lệnh, exit và job/artifact ID. | **BLOCKED Mac**. |
| `#3:Acceptance criteria / 2.01` | Vector `V1/.github/workflows/ci.yml/01` đối chiếu event PR và push vào `develop`/`master`, quyền `contents: read` và SHA checkout chính xác trong CI. Legacy aggregate xanh nhưng verifier từ chối protected executor thiếu host gate ở run `45992509396`. [Parity inventory](parity/v1-parity-inventory.md#tracked-repo-operations-and-contracts) · [CI](../.github/workflows/ci.yml) · [Run 45992509396](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/45992509396) | **OPEN DEV**. Phép aggregate-only PASS. Còn thiếu receipt workload Mac tương thích và evidence cho các vector áp dụng còn lại. |
| `#3:Acceptance criteria / 2.03` | Receipt [#162, head `b9d82de`](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/pull/162). Approval `a88b429c97397e490538a2709fc4f89e` → generation 3 admit/CLEAN → snapshot success [`46027965254`](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46027965254) → revoke, ledger tombstone `140606694875` → snapshot failure [`46028719696`](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46028719696) với `prior_run=46027965254`. Cùng canonical ID chuyển failure và PR về BLOCKED. `140606694875` là ID của ledger tombstone. <br> **Expiry · develop · #234.** Head `a5ed6dfbe8ee456f3929a19c8e59fbb97cb74d8c`, revision protected `f2e793b70857e6c2be432a9be01921099a553d0a`. App `5861007`, cùng canonical check. Snapshot trước `invalidateBy` có `admit=true`, PR `clean`. Receipt expiry trỏ về snapshot trước. Sau sweep tại hoặc sau ngưỡng, `admit=false` với reason `approval deadline reached`, PR `blocked`. [Success 46656188390](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46656188390) → [Expiry 46667863148](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46667863148). <br> **Newest-failed · develop · #268.** Head `2636ced3dea48a9c168ef0d0b96913af7cdeb44d`, revision protected `4e80690f90ff50d56508c7514646a028144c60e4`. Hai canonical check cùng head và App `5861007`. Check cũ `success`, check mới `failure`, API `filter=latest` chọn check mới, PR `blocked`. Receipt reconcile trỏ về snapshot duplicate, retire check cũ và giữ check mới làm canonical `success`. PR sau reconcile là `unstable`. [Duplicate 46781827951](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46781827951) → [Reconcile 46782236864](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46782236864). <br> Cả bốn run trên `develop` đều có `attempt=1`. | **PASS revoke #162** theo receipt. **PASS harness offline** cho expiry và `newest-failed`. **PASS live expiry** và **PASS live newest-failed** trên `develop` trong phạm vi read-back nêu trên. **OPEN** cho toàn bộ AC. Job `v2` trên exact PR head còn chờ. |
| `#3:Acceptance criteria / 2.04` | Request mới trên cùng SHA gọi `markPending()` để hạ success. Completion cũ giữ trạng thái pending. Chỉ receipt bind request mới được admit. Các test `TA3-F-04` và `TA3-F-08` chứng minh fence và journal giữ request, generation, executor và proof sau khi hạ. [Publisher tests](../test/tools/trusted-admission-publisher.test.ts) | **OPEN DEV**. Replay và journal PASS offline. Còn thiếu chuỗi evidence nối material replan cụ thể với request thay thế, fence và evidence cũ còn truy xuất được. |

Regression S4 chạy qua `appCheckTransition()` mà `appEvidence()` gọi. Trên logic `da76b10`, snapshot trước chỉ có `A` canonical success, snapshot sau có `B > A` canonical failure và read-back của `A` là retired failure. FAIL-before trả `Missing expected rejection.` Sau fix, replay từ chối `B`. Hai positive control đều PASS trước và sau fix (`A` success → `A` failure và snapshot duplicate `[A,B]` → giữ `B`, retire `A`). Test nằm trong [trusted-admission-workflow](../test/tools/trusted-admission-workflow.test.ts). Unit expiry đi qua `sweep()` trong [trusted-admission-publisher](../test/tools/trusted-admission-publisher.test.ts).

Trên base `9decafa`, regression qua entry point S4 chạy `failure + prior_run` với kết quả từ `revoke()`. Harness chấp nhận transition, khiến assertion từ chối proof expiry đỏ với `Missing expected exception.` Với `app_expected=expiry`, verifier loại receipt revoke, PR khác cùng SHA và check bị hạ trước `invalidateBy`. Positive giữ success ngay trước ngưỡng rồi gọi `sweep()` tại ngưỡng, đọc lại hai generation và evidence gốc. Regression `newest-failed` qua cùng entry point kiểm `filter=latest` trả ID failure cao hơn, đồng thời từ chối khi API trả ID cũ hoặc thiếu success cũ. [Workflow tests](../test/tools/trusted-admission-workflow.test.ts)

**GAP còn mở · Refs #82.** Hai cặp receipt ghi lại trạng thái PR lúc đọc trên `develop`.

- **BLOCKED · A2/A3 tại ref update.** Cần lần merge qua deadline khi invalidator trễ hoặc offline trên route thật, kèm kết quả merge và branch ref trước/sau.
- **BLOCKED · Recovery SLA.** Cần đo thời gian phát hiện, hạ check và phục hồi khi publisher hoặc runner gián đoạn.
- **OPEN · S5/S6/S7.** Cần receipt riêng cho S5 `brain-real` authorization trên exact SHA, S6 runner recovery/quarantine, và S7 recorder trước Cognee kèm lần đo lại Gate 0.

## DoD và evidence cần thu

| DoD | FAIL-before | PASS-after cần có | Trạng thái giao S4 |
| --- | --- | --- | --- |
| 5 · C1 / docs skip | Baseline runtime thiếu proof riêng từng job dù aggregate xanh. Git fixtures cũng kiểm ADR và README đã phân scope đúng ở legacy. | `scope` + `receipt` trên 3 PR, đối chiếu legacy jobs. Full có mọi job ID và gate, ADR có coordinator và 0 proof, README có v2. PR đổi policy thiếu approval bị deny. | Local Git fixtures. GitHub **NOT RUN**. |
| 5 · C2/C3 | Baseline thiếu ranh giới guest, hoặc source path list bị cắt trước runtime/policy. | Rehearsal isolation có guest thật, trusted reader xác nhận độc lập. Controller Git object kiểm đầy đủ raw diff, cả đổi tên, blob thiếu, >3.000 path và stacked base. | C3 unit/local Git. Hosted và guest **NOT RUN**. |
| 5 · C4, M1/M2 · aggregate alone insufficient | Replay aggregate cũ nhận một shard. Replay lookup cũ chấp nhận metadata không đủ ràng buộc. | `aggregate-only` qua verifier thật. Thêm evidence của executor thực thiếu job/gate hoặc bị ngắt, rồi positive trên request mới với đủ roster. Trên nhánh thử, context của nguồn khác không thỏa rule pin App. | Replay và verifier unit. Hosted/App **NOT RUN**. |
| 6 · C5 · dual contexts, source pin, master | Baseline thiếu context App nếu legacy bị retire trước flip, hoặc branch rule không pin nguồn. | Trên từng target, đối chiếu required contexts hiệu lực với đúng một canonical context từ App trên cùng head. So `filter=latest` với IDs, read-back PATCH, blocked/mergeable thực tế và diễn tập rollback. | Master dispatch và read-back có code. Hosted / O-3 **NOT RUN**. |
| 6 · A1 · binding | Approval cho SHA/scope/policy/identity khác vẫn được dùng. | Owner approval thật đúng SHA, target, proposed digest, epoch, scope, review ref và TTL. Các negative giữ chính head quan sát và ghi lý do deny. | Unit coverage. App **NOT RUN**. |
| 6 · A2/A3 · merge-time | Baseline giữ check xanh sau deadline hoặc dùng completion đến muộn. | Thu evidence như phần rehearsal, gồm invalidator offline/trễ, overlap với deadline, đường auto-merge, timeout recovery, cùng SHA không merge được khi authorization mất. | Unit cho publisher/revoke/sweep. Hosted/App **NOT RUN**. Merge-time enforcement **BLOCKED** chờ SA và bằng chứng tại GitHub. |

Mỗi cặp lưu fixture digest, baseline/implementation SHA, target tip, exact head, policy/roster digest, PR, run/attempt/job/check/artifact IDs và expected/actual. Dùng kết quả unit cho regression logic. Đóng finding cần review, CI chính SHA, negative E2E và positive control.

## Checklist Owner · O-1, O-2, O-3, O-4, O-7

1. Đối chiếu repository ID, App **`gogo-admission` (5861007)** và installation chỉ ở repo này, Checks write và Metadata read. Xác nhận agent identity riêng, không admin. Snapshot protection/rulesets hiệu lực của cả hai target, gồm source ID của legacy checks, strict/up-to-date, enforce admins, bypass rỗng, chặn direct/force push và PR bắt buộc.
2. Pin numeric GitHub user ID do Owner xác nhận vào `ownerIds` trong `tools/trusted-admission/approval-policy.json` qua protected review. Ghi `approverEpoch`; đổi danh sách Owner có chủ đích thì nâng epoch. Tách App ID (nguồn check) khỏi Owner user ID (actor ký approval).
3. Kiểm environment `trusted-admission` chỉ cho branch `develop`, gồm cả rule phân loại branch/tag. Canary vô hại: positive từ publisher đã review, negative từ PR branch, tag cùng tên và đường workflow ngoài publisher. Lưu job/deployment IDs, rules, repo visibility/plan và kết quả. Nhánh `develop` một mình không giới hạn theo workflow. Nếu một đường ngoài publisher nhận canary, dừng.
4. Sau khi canary được xác nhận, Owner tự tạo và lưu private key của App trực tiếp trong environment `trusted-admission` với tên `ADMISSION_APP_PRIVATE_KEY`. Đặt environment variable `ADMISSION_APP_ID=5861007`. Xác nhận environment, actor và checkout trên publisher chính thức.
5. **S3 checkpoint.** Owner dispatch `approve` lần đầu từ protected `develop` cho PR thử có policy change, nêu target, exact SHA, scope, proposed digest, review ref và TTL hợp lệ. TTL phải dài hơn invalidation margin hiện tại là 120 phút để có positive. Ghi approval/check IDs, snapshot success trên đúng source và hiệu lực branch rule thử bằng read-back của publisher và GitHub UI/API. Dispatch `revoke` cho cùng target/SHA/approval ID, xác minh tombstone và cùng canonical ID chuyển failure. Ghi deny trên nhánh thử rồi xác nhận checkpoint để mở các bước `app`.
6. **Trước flip.** Hoàn tất ma trận và SA sign-off, gồm A2/A3, SLA recovery và master policy parity. Backfill mọi PR mở theo exact head cho từng target. Đối chiếu required checks hiện hành và canonical context của App trên từng head. Xác nhận riêng required context theo test merge SHA nếu GitHub chọn commit đó. Trên nhánh thử có protection tương đương, chạy ca sai nguồn, newer failure, revoked/expired và positive.
7. **O-3, Owner thực hiện từng nhánh.** Xác nhận canonical context trên rule hiệu lực của `develop` là `trusted-admission/develop` từ **`gogo-admission`** (App ID **5861007**). Đọc lại API/UI, lưu before/after và chứng minh PR âm bị chặn, PR dương hợp lệ mergeable và consumer đúng đường. Khi đủ evidence cho `master`, Owner thực hiện O-3 riêng với `trusted-admission/master` và cùng App ID.
   `master` không có workflow riêng và một `push` chạy YAML của chính ref được push, nên không workflow nào trên `develop` nghe được push vào `master`. Publisher trên protected `develop` nghe `pull_request_target` loại `closed` của PR vào `master` (GitHub lấy YAML và checkout từ default branch); job chỉ chạy khi PR đã merge. Nó đọc tip `master` từ GitHub rồi sweep mọi PR đang mở vào `master`: canonical check có `baseSha` khác tip bị hạ với lý do `protected target tip moved`, và PR đó phải dispatch lại controller. Tip `master` đổi bằng đường khác (push trực tiếp) được scheduled sweep quét lại ở tick kế tiếp theo cấu hình, cách tối đa 60 phút; thời gian thực tế phụ thuộc scheduler và writer queue. Cần đo trên GitHub một lần sau khi merge một PR vào `master`: job `publish` của event `closed` phải thực sự chạy (không `skipped`) và qua được rule branch của environment `trusted-admission`. Nếu GitHub báo ref của event là `master`, điều kiện cấp job bỏ qua job trong im lặng và chỉ còn scheduled sweep hoặc Owner dispatch để recovery. Sweep cũng yêu cầu `master` là nhánh protected; nếu không, sweep ghi lỗi cho target `master` và kết thúc lượt với trạng thái failure.
8. **S4b, rollout cho `develop`.** Owner snapshot effective rule với hai check đang required là `v2` (GitHub Actions) và `trusted-admission/develop` (`gogo-admission`, App ID **5861007**). Vào **Settings → Branches/Rulesets → rule áp dụng cho `develop` → Required status checks**. Bỏ requirement `v2` và giữ `trusted-admission/develop` từ App đã pin. Giữ nguyên enforce admins, strict mode hiện hành và bypass list rỗng; chỉ đổi danh sách required checks. Lưu readback trước và sau, gồm strict mode, enforce admins và bypass list. Trên rule hiệu lực, lưu positive control được phép merge và negative control bị chặn.

   Giữ approval `ci-policy` trên exact PR head cho thay đổi CI. Lưu run của Ready PR, canonical check ID/App ID, exact head và job ID PostgreSQL/Temporal của Draft PR có label `ci:integration` và path scope full. Sau merge, lưu push run có hai commit SHA, tree OID và canonical check ID, rồi xác nhận các job legacy skip khi có admission `full` cho đúng tree và base. Lưu thêm một push run thiếu proof đã chạy đầy đủ. Chốt rollout khi có đủ các phép kiểm và Owner readback. `master` tiếp tục dùng producer legacy hiện hữu.

   Khi TA hỏng, giữ gate đóng. Mất hoặc kẹt hàng đợi ở single runner `gogo-admission-control` sẽ chặn admission. Sengi từng chậm provisioning và publisher đã chuyển khỏi Sengi.

   Với Ready PR nội bộ, Owner chạy `gh workflow run ci.yml --ref <PR-head-branch>`. So `run.head_sha` với exact PR head và lưu hai context `v2`, `integration` đã chạy thành công. Ref đã trôi hoặc fork không dispatch được đúng head thì ghi **BLOCKED**. Dispatch legacy chỉ cung cấp evidence chẩn đoán.

   **Rollback S4b.** Khôi phục producer `v2` tự động cho Ready qua PR và xác minh check `v2` chạy thành công trên exact head. Owner thêm lại requirement `v2` từ GitHub Actions theo snapshot, giữ `trusted-admission/develop` required, đọc lại effective rule và chạy lại positive/negative control.

   **Break-glass khi code trên `develop` làm TA hỏng.** Owner mở PR khôi phục hoặc revert, review exact head và thu evidence legacy trên head đó. Ghi incident, người thực hiện, PR/SHA, lý do, kết quả CI và snapshot rule trước khi dùng admin override tạm thời để merge đúng PR khôi phục. Ngay sau merge, tắt override và bật lại enforcement của `trusted-admission/develop` từ App đã pin. Lưu audit event và readback rule, rồi xác minh TA phục hồi bằng một request mới trên tip vừa khôi phục.

Owner có thể dùng các lệnh chỉ đọc này trước và sau mỗi lần đổi. Chạy một lượt cho mỗi `branch` và exact `head`. Nếu có ruleset, lưu thêm ruleset chi tiết cùng bypass list từ UI/API có quyền Owner.

```bash
repo=GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2
gh api "repos/$repo/branches/$branch/protection"
gh api "repos/$repo/rules/branches/$branch"
gh api --paginate "repos/$repo/commits/$head/check-runs?filter=all&per_page=100" \
  --jq '.check_runs[] | {id, name, head_sha, conclusion, external_id, app_id: .app.id}'
```

## Câu hỏi còn mở cho SA

- GitHub bảo đảm authorization được kiểm tại thời điểm cập nhật ref bằng cơ chế nào nếu thao tác merge đang bay qua deadline? Merge API công bố precondition cho head SHA. Cần chứng minh thêm deadline và epoch tại boundary của GitHub, bao gồm UI, API, auto-merge và merge queue, và quyết định Owner nếu provision identity merge riêng. [GitHub pull request merge API](https://docs.github.com/en/rest/pulls/pulls#merge-a-pull-request)
- Đường bootstrap policy parity cho `master` là gì? Trigger khi master tip di chuyển đã có (PR merge vào `master` và tick mỗi giờ, xem checklist mục 7). Cần receipt live để xác nhận route scheduled sweep trên GitHub. Điều kiện production gồm invalidation trên mọi đường và parity đã kiểm chứng.
- Nếu nhiều PR dùng cùng SHA/target, consumer nào chứng minh đồng thời mọi binding còn hợp lệ? Nếu GitHub sort/order hoặc cập nhật check hoàn tất khác giả định của S3 thì chọn chiến lược journal/canonical nào?

Tham chiếu [Issue #82](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/issues/82), [S3 #97](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/pull/97), [GitHub required status checks](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks) và [Checks API](https://docs.github.com/en/rest/checks/runs).
