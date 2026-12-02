# G5 host preload · #232

Một request `start/codex/builder` đã duyệt, một linked worktree, một file `g5-proof.txt`.
Owner giữ custody của approval, worker attestation, Codex login và GitHub App.
Chạy trên Mac mini bằng `gogo-exec` (UID 502), từ thư mục gốc của checkout
candidate nằm ngoài `~/work`, với Node 22 theo `package.json`. Dừng ở bước có
**BLOCKED** cho tới khi hạ tầng hoặc quyền tương ứng sẵn sàng.

## 1. Chuẩn bị một task pilot

Chạy sau khi `commission` và `doctor` thành công. Dùng config pilot 1 mode
0600, thêm object `dispatch` gồm `runId`, `createdAt`, `grantExpiresAt`,
`namespace`, `agentId`, `approvalCapabilityId`, `repository`, `tenantRoot`,
`worktreeRoot`, `credentialRef` và `baseSha`. Giữ các giá trị cố định khi
retry. Owner đối chiếu checkout sandbox và `refs/heads/main` với GitHub
repository `1476144936`, installation `187497840`. CLI kiểm SHA trên checkout
và lấy repository ID nội bộ bằng `workspaceEntry()`.

Trusted Node preload của deployment đăng ký ports qua
[`configurePilotDispatch()`](../tools/g5-pilot-dispatch.ts). Cần grant lookup,
Goal intake, plan inputs và critique đã xác thực, command authority cho
approval và execution route, cùng notice adapter có ACK bền vững. Adapter
critique phải dùng lại bằng chứng cho cùng digest khi retry. Dùng Temporal
namespace đã đăng ký riêng cho pilot vì control queue được phân theo product.
`prepare` cần proof Owner và worker đã xác thực,
app/recovery DSN và control DSN. Commission pilot 1 cấp membership
`g5-readiness`. Deployment phải cấp quyền nghiệp vụ cho Goal create/read,
plan publish, review open/respond, root grant issuance và ordered admission
trước lượt chạy. Owner cần sẵn grant riêng `approve/owner-review` cho plan.
Dùng `pilotPlanPath(config, runId)` để xác định Goal và plan khi cấp quyền.

```sh
node --import tsx --import "$G5_DISPATCH_PRELOAD" tools/g5-pilot.ts prepare "$G5_PILOT_CONFIG"
```

CLI báo `BLOCKED` kèm quyền hoặc adapter thiếu. Khi đủ quyền, CLI cấp hoặc
dùng lại hai direct grant cho builder qua `PolicyAdmin.issueRootGrant()`.
`use/agent` gắn agent đã cấu hình. `dispatch/repository` gắn ID nội bộ.
Một Goal và một PlanVersion chứa đúng một task low-risk cho
`g5-proof.txt`. Output có task path, scope epoch, plan digest, write key,
base SHA/ref và grant refs. Giữ `runId` để dùng lại Goal, plan và hai grant.

## 2. Owner duyệt và worker claim

Owner chạy `review` với `goalId` từ output `prepare`. Kiểm task, scope,
installation, hai repository ID, base SHA/ref, `g5-proof.txt` và hai grant refs
trên card. Owner tự nhập cặp `reviewId` và `planDigest` từ card vào lệnh độc lập.

```sh
node --import tsx --import "$G5_DISPATCH_PRELOAD" tools/g5-pilot.ts review "$G5_PILOT_CONFIG" "$GOAL_ID"
node --import tsx --import "$G5_DISPATCH_PRELOAD" tools/g5-pilot.ts approve "$G5_PILOT_CONFIG" "$GOAL_ID" "$REVIEW_ID" "$PLAN_DIGEST"
```

Digest cũ bị từ chối. Lưu approval ID từ `event.reference.evidenceId` và
policy version của approval grant từ deployment. Worker dùng proof worker, cùng run, digest
và epoch từ card để chạy lệnh sau.

```sh
node --import tsx --import "$G5_DISPATCH_PRELOAD" tools/g5-pilot.ts await-claim "$G5_PILOT_CONFIG" "$GOAL_ID" "$PLAN_DIGEST" "$SCOPE_EPOCH"
```

Control worker xử lý approval theo thứ tự. CLI đợi có giới hạn tới
`executing`, `admission_open` và `sequence === workflow_sequence`. Receipt
gồm `path`, `planDigest`, `scopeEpoch`, `approvalId`, `requestId` và
`admitted: true`. Retry cùng binding trả cùng receipt khi claim còn hợp lệ.
Mốc pilot 2 dừng tại dispatchability. Bước 3 bắt đầu lượt pilot 3.

## 3. Operator xuất manifest và chuẩn bị host

Thêm `dispatch.attempt` vào config với `queueId`, `leaseEpoch`,
`workerProofPublicKey`, `inventoryRoot`, `ledgerPath`, `hostId`, `bootId`
và `daemonId`. Dùng đường dẫn tuyệt đối cho public key, inventory và ledger.
Dùng home operator làm `tenantRoot` và đặt `worktreeRoot` dưới `~/work`.
Chọn lease epoch cao hơn các lease trước của worktree trong tenant.

`export` kiểm claim đã lưu, approval và grant hiện hành. CLI dùng lại ID
của run, attempt và lease khi retry. Trusted preload có thể cung cấp
`attempt.provision(isolation)` để cấp binding qua provision role.
CLI đọc lại binding qua app login trước khi trả đường dẫn. Manifest và
request nằm trong `g5-attempts` ngoài `~/work`, với mode 0600. Workload chỉ
được yêu cầu ghi run ID và một newline vào `g5-proof.txt`.

`attest` xác thực worker và session qua broker trước khi gọi
`attempt.sign(claims)` đã cấu hình trong trusted preload. Adapter gửi yêu cầu
tới issuer chạy dưới identity riêng. Issuer xác thực worker và session trước
khi ký chuỗi ASCII của `canonicalDigest(claims)` bằng Ed25519 và trả signature
base64url. **BLOCKED** nếu thiếu issuer đã xác thực worker/session hoặc private
key của issuer có thể được đọc bởi `gogo-exec`, kể cả qua preload trong tiến trình
CLI. CLI kiểm signature với `workerProofPublicKey`, cùng file mà
`G5_WORKER_PUBLIC_KEY` trỏ tới. Chọn `EXPIRES_AT` UTC còn hiệu lực suốt lượt
chạy và replay, tối đa 10 phút tính từ lúc chạy `attest`. Giữ nguyên giá trị
đó khi retry lệnh attest.

```sh
run_pilot() {
  verb="$1"
  shift
  node --import tsx --import "$G5_DISPATCH_PRELOAD" tools/g5-pilot.ts "$verb" "$G5_PILOT_CONFIG" "$GOAL_ID" "$PLAN_DIGEST" "$SCOPE_EPOCH" "$@"
}
EXPORT_JSON="$(run_pilot export)"
ATTEST_JSON="$(run_pilot attest "$EXPIRES_AT")"
export G5_MANIFEST_PATH="$(printf '%s' "$EXPORT_JSON" | jq -er '.manifestFile')"
REQ="$(printf '%s' "$EXPORT_JSON" | jq -er '.requestFile')"
export G5_WORKER_PROOF="$(printf '%s' "$ATTEST_JSON" | jq -er '.proofFile')"
```

Chuẩn bị `policy.json` gồm `environmentId` và `rolePolicy` khớp release đã
provision. `pg.json` gồm `{"url":"postgresql://…"}` của app login chỉ thuộc
`v2_app`. Denial custody cung cấp journal root, witness và signing key của
recovery gate đang mở. Dùng file UID 502, mode 0600, dưới home riêng. Tất cả
state, PEM, worker proof và journal nằm ngoài `~/work`. Ghim image theo Docker
image ID `sha256:…`. Codex egress sidecar đã khởi động từ image pin, tên
`${G5_EGRESS_PREFIX}-codex`. Xác nhận source và destination của Colima mount
chỉ chia sẻ cây `~/work`.

Chạy các lệnh dưới đây trong shell `gogo-exec` dành cho G5. Điền các biến báo
thiếu bằng giá trị release. Lấy `APPROVED_G5_WORKLOAD_IMAGE` và
`APPROVED_G5_EGRESS_IMAGE` từ hồ sơ release đã duyệt để đối chiếu với cấu hình
runtime. Giữ nội dung secret ngoài argv.

```sh
set -eu
umask 077
test "$(id -un):$(id -u):$HOME" = 'gogo-exec:502:/Users/gogo-exec'
test "$(pwd -P)" = "$(git rev-parse --show-toplevel)"
case "$(pwd -P)/" in "$HOME/work/"*) exit 1;; esac
unset DOCKER_HOST DOCKER_CONTEXT NODE_OPTIONS
C="$HOME/.config/gogo"
S="$HOME/.local/state/gogo/g5"
mkdir -p -m 700 "$S/inventory" "$S/artifacts" "$S/credentials" "$S/evidence"
export G5_DOCKER_BINARY="$(command -v docker)" G5_COLIMA_BINARY="$(command -v colima)"
export G5_DOCKER_SOCKET="unix://$HOME/.colima/g5/docker.sock"
export G5_GITHUB_APP_ID=5992876 G5_GITHUB_INSTALLATION_ID=187497840 G5_GITHUB_REPOSITORY_ID=1476144936
export G5_GITHUB_PRIVATE_KEY_PATH="$C/sandbox-app.pem"
export G5_POLICY_PATH="$C/policy.json" G5_PG_CONFIG_PATH="$C/pg.json"
export G5_WORKER_PUBLIC_KEY="$C/worker.pub"
export G5_INVENTORY_ROOT="$S/inventory" G5_ARTIFACT_ROOT="$S/artifacts" G5_CREDENTIAL_STATE="$S/credentials"
export G5_LEDGER_PATH="$S/publish.sqlite" G5_SLOT_PATH="$S/slots.sqlite"
: "${G5_JOURNAL_ROOT:?denial custody journal directory}" "${G5_JOURNAL_WITNESS:?signed head path}" "${G5_JOURNAL_KEY:?journal key path}"
: "${G5_WORKLOAD_IMAGE:?approved workload image ID}" "${G5_EGRESS_IMAGE:?approved egress image ID}" "${G5_EGRESS_PREFIX:?egress name prefix}"
: "${G5_HOST_ID:?deployment host ID}" "${G5_CREDENTIAL_REF:?credentialRef}" "${G5_CREDENTIAL_TENANT:?canonicalDigest(scope)}"
export G5_JOURNAL_ROOT G5_JOURNAL_WITNESS G5_JOURNAL_KEY G5_WORKLOAD_IMAGE G5_EGRESS_IMAGE G5_EGRESS_PREFIX
export G5_HOST_ID G5_CREDENTIAL_REF G5_CREDENTIAL_TENANT
test "$(stat -f '%u:%Lp' "$G5_GITHUB_PRIVATE_KEY_PATH")" = 502:600
test "$(stat -f '%u:%Lp' "$HOME/.codex/auth.json")" = 502:600
test "$G5_WORKLOAD_IMAGE" = "${APPROVED_G5_WORKLOAD_IMAGE:?workload image ID from the approved release}"
test "$G5_EGRESS_IMAGE" = "${APPROVED_G5_EGRESS_IMAGE:?egress image ID from the approved release}"
test -S "${G5_DOCKER_SOCKET#unix://}"
export G5_DAEMON_ID="$("$G5_DOCKER_BINARY" --host "$G5_DOCKER_SOCKET" info --format '{{.ID}}')"
export G5_BOOT_ID="$("$G5_COLIMA_BINARY" ssh --profile g5 -- sudo -n cat /proc/sys/kernel/random/boot_id)"
E="$(mktemp -d "$S/evidence/run.XXXXXX")"
"$G5_COLIMA_BINARY" ssh --profile g5 -- mount >"$E/guest-mount-summary.txt"
git rev-parse HEAD >"$E/candidate.sha"
cp "$REQ" "$E/request.json"
```

Owner kiểm `guest-mount-summary.txt` trước khi tiếp tục. Entry kiểm mount thực tế và
dùng thư mục tạm trong `~/work` để xác nhận source trước khi cài binding.
PEM và Docker socket chỉ ở host. Nếu guest probe thiếu sudo, sai boot/daemon
hoặc thiếu tầm nhìn `/proc`, entry phải deny hoặc giữ quarantine nếu lỗi xảy ra sau launch.

## 4. Chạy, replay và lấy receipt

Bắt đầu observer trên host trước khi chạy entry. Trong lượt chạy live, Owner
lấy mountinfo từ guest Colima `g5` với `G5_COLIMA_BINARY` và `E` của lượt chạy.
Đối chiếu các filesystem type trong `guest-mounts.txt` với allowlist trong
[`host-processes.ts`](../src/execution/internal/host-processes.ts#L76-L90) và
ghi lại sai khác trong evidence. Bước thu thập này không chặn lượt chạy.
Entry vẫn áp dụng kiểm tra mount lúc admission.

```sh
if ! "$G5_COLIMA_BINARY" ssh --profile g5 -- sudo -n cat /proc/self/mountinfo \
  >"$E/guest-mounts.txt" 2>"$E/guest-mounts.err"; then
  printf '%s\n' 'guest mountinfo capture failed' >&2
fi
```

Lúc container còn chạy, observer lấy mount evidence bằng
`docker --host "$G5_DOCKER_SOCKET" inspect --format '{{json .Mounts}}' "$CONTAINER_ID"`.
Đối chiếu cả source/destination, bind RW chỉ đúng worktree. Ghi một writer
tranh cùng worktree trong lúc lease held và verdict `busy`. Không lưu container
env hoặc toàn bộ Docker inspect.

Chạy entry trong shell `gogo-exec` đã chuẩn bị ở bước 3.

```sh
run_g5() { node --import tsx --import ./src/entry/g5-host-preload.ts src/entry/execution.ts "$REQ"; }
run_g5 >"$E/publish.json"
run_g5 >"$E/replay.json"
jq -e '.status == "published"' "$E/publish.json"
test "$(jq -cS . "$E/publish.json")" = "$(jq -cS . "$E/replay.json")"
SHA="$(jq -er '.sha' "$E/publish.json")"
```

`receipt` đối chiếu inventory và publish ledger với một execution, một
delivery đã xác nhận và một lease released qua tenant RLS. `reconcile` đọc
thêm ref, PR theo head/base, sole parent, danh sách file thay đổi và nội dung
`g5-proof.txt` tại prepared SHA
trên đúng GitHub installation và repository. Trusted preload cấp
`attempt.readRemote` bằng [`sandboxGitHubReadback`](../src/execution/internal/github-publish.ts)
với installation token chỉ đọc.

```sh
run_pilot receipt >"$E/local-receipt.json"
run_pilot reconcile >"$E/reconciled.json"
jq -e --arg sha "$SHA" '.stop == "verified_stopped" and .hostProcesses == 0 and .preparedSha == $sha' "$E/reconciled.json"
```

Chuyển `request.json` và `publish.json` sang thư mục evidence trên máy Owner.
Owner chạy readback độc lập với lượt `reconcile` trên host. Đặt `E` trỏ tới
thư mục này và cung cấp `GH_TOKEN` qua cơ chế cấp secret trên máy Owner. Token
chỉ có quyền đọc Contents và Pull requests của sandbox.

```sh
set -eu
umask 077
: "${E:?readback evidence directory}" "${GH_TOKEN:?Owner read-only sandbox token}"
export GH_TOKEN
REQ="$E/request.json"
PR="$(jq -er '.number' "$E/publish.json")"
SHA="$(jq -er '.sha' "$E/publish.json")"
REPO=GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox
gh api "repos/$REPO/pulls/$PR" --jq '{number, url:.html_url, head:.head.ref, sha:.head.sha, base:.base.ref, repoId:.head.repo.id}' >"$E/pr.json"
BR="$(jq -er '.head' "$E/pr.json")"
test "$(jq -er '.sha' "$E/pr.json")" = "$SHA"
test "$(jq -er '.repoId' "$E/pr.json")" = 1476144936
BASE="$(jq -er '.write.baseRef | sub("^refs/heads/"; "")' "$REQ")"
test "$(jq -er '.base' "$E/pr.json")" = "$BASE"
gh api --method GET --paginate "repos/$REPO/pulls" -f state=all -f base="$BASE" \
  -f head="${REPO%%/*}:$BR" --jq '.[].number' >"$E/matching-prs.txt"
test "$(cat "$E/matching-prs.txt")" = "$PR"
test "$(gh api "repos/$REPO/commits/$SHA" --jq '[.parents[].sha] | join(",")')" = "$(jq -er '.write.baseSha' "$REQ")"
test "$(gh api "repos/$REPO/git/ref/heads/$BR" --jq '.object.sha')" = "$SHA"
gh api --paginate --slurp "repos/$REPO/pulls/$PR/files" >"$E/pr-files.json"
jq -e '[.[][] | .filename] == ["g5-proof.txt"] and all(.[][]; .previous_filename == null)' "$E/pr-files.json"
```

## 5. Reconcile lease

Nếu cần recovery, retry chính execution entry với cùng request. Entry
tiếp tục `reconcileFinished` trên record `stopped` hoặc `exited` với cùng
host/boot/daemon. [`WorkspaceLeaseCoordinator.recordStop`](../src/execution/internal/workspace-leases.ts)
đối chiếu binding và stop receipt trước release. Quan sát writer thứ hai
trước release để chứng minh contention trên host.

Nếu `stop_unconfirmed` hoặc `quarantined`, giữ lease và slot. **BLOCKED**
nếu chưa có host operator API cho `ProcessLifecycle.reconcile` và
`recordStop` với receipt lại được xác minh. TTL, reboot và thao tác SQL
không cấp quyền release. Remote outcome chưa rõ thì đối chiếu ledger, ref
và PR trước cleanup. Replay sau published dùng cho #20 AC1.02. #20 AC1.04 cần
ca mất phản hồi riêng. Nghiệm thu #18 AC1.01–.03 và #19 AC1.01–.02 cần Owner
chạy trên host và lưu evidence stop, contention và quarantine.

## 6. Commission G5 runtime trên Mac mini

Owner duyệt host, profile, release, identity, quyền custody và cửa sổ thực thi. Dùng PostgreSQL 17 dành riêng cho deployment, có extension `vector` và ba database. Database runtime bắt đầu trắng. Hai database `temporal_persistence` và `temporal_visibility` có login cùng tên với database tương ứng. Cấp quyền sở hữu từng database cho login tương ứng và thu hồi `CONNECT`, `TEMPORARY` của `PUBLIC` trên hai database Temporal.

### Cấu hình operator

Dùng checkout release đã duyệt. Đặt config và secret file dưới quyền operator, mode `0600` hoặc `0400`. Dùng đường dẫn tuyệt đối. Đặt denial log, witness và HMAC key ngoài PGDATA, Temporal data và backup set dùng để restore database. Chuẩn bị thư mục custody trống mode `0700`, file key nhị phân ít nhất 32 byte và một đường dẫn witness chưa tồn tại trong thư mục riêng được bảo vệ. Giữ bản sao custody độc lập. Journal và witness do `commission` tạo.

Cấu hình JSON có các trường sau.

| Trường | Giá trị |
| --- | --- |
| `environmentId`, `rolePolicy`, `policyDigest`, `scope` | ID deployment, RolePolicy đã duyệt, digest từ `rolePolicyDigest(rolePolicy)` và Product scope đầy đủ. |
| `identities.owner`, `identities.worker` | Mỗi binding có `subject` gồm `actorId` và `principalId`, `externalId`, `epoch`, `proofFile`, `publicKeyFile`. Dùng hai subject, identity và signing key riêng. |
| `database` | Từng giá trị trỏ tới một file DSN PostgreSQL một dòng. Cả bộ trỏ vào cùng host, port và database runtime. Xem bảng login dưới đây. |
| `custody` | `directory`, `witness` và `keyFile`. |
| `inventory` | `artifact` là inventory bytes canonical và `signature` là Ed25519 detached signature nhị phân. Inventory rỗng cũng phải ký. |
| `temporal` | `serverDbHost`, `serverDbPort` cho server trên private network, `probeDbHost`, `probeDbPort` cho operator, `frontendAddress` là `127.0.0.1:7233`, `configFile` trỏ tới `production.yaml`. `persistence` và `visibility` mỗi phần có `passwordFile` riêng và `version` lấy từ output của schema script. |

| Key DSN | Login |
| --- | --- |
| `bootstrap` | Cluster bootstrap admin, dùng trong cửa sổ commission. |
| `migrator` | `g5_migrate` |
| `provision` | `g5_provision` |
| `control` | `g5_control` |
| `app` | `g5_exec_app` |
| `recovery` | `g5_recovery` |
| `verifier` | `g5_inventory_verifier` |

Mỗi proof file chứa `{ claims, signature }`. Claims gồm `channel` (`cli` cho Owner, `worker` cho service worker), `externalId`, `sessionId`, `subject`, `scope`, `environmentId`, `policyDigest`, `expiresAt` theo ISO UTC. Signer được Owner duyệt ký ASCII của `canonicalDigest(claims)` bằng Ed25519. Mã hóa signature bằng base64url và lưu public key tương ứng dưới dạng PEM SPKI. Operator cài public key từ nguồn đã xác minh.

Cài production inventory pin tại `/etc/gogo/brain/inventory-pin.json`, file root:root `0444` trong thư mục root:root `0755` trên read-only mount. Pin chứa `environment_id`, `inventory_digest`, `public_key_spki` và `key_id`. Áp dụng quy trình custody và ký inventory hiện hành. [Persistence runbook](persistence.md#restore-custody-and-erasure)

### Khởi tạo hai schema Temporal

Dùng đúng cặp image `1.32.2` với digest từ release. [Temporal pins](../src/temporal/topology.ts)

Build image chạy schema từ thư mục repo. Đặt `TEMPORAL_SCHEMA_IMAGE` bằng ref đầy đủ kèm digest ở liên kết trên. Image bổ sung PostgreSQL 17 client để script đọc version qua `psql`.

```sh
docker build --build-arg TEMPORAL_SCHEMA_IMAGE="$TEMPORAL_SCHEMA_IMAGE" \
  -f deploy/g5/temporal/schema-tools.Dockerfile -t g5-temporal-schema deploy/g5/temporal
```

Đặt `TEMPORAL_SECRETS_DIR` bằng đường dẫn tuyệt đối tới thư mục chứa `temporal_persistence.password` và `temporal_visibility.password`. Kiểm UID của schema tool đọc được hai file. Đặt `PG_NETWORK` bằng tên private network có PostgreSQL tại `pg:5432`.

```sh
docker run --rm --network "$PG_NETWORK" -e G5_TEMPORAL_DB_HOST=pg \
  -v "$PWD/deploy/g5/temporal-schema.sh:/tmp/temporal-schema.sh:ro" \
  -v "$TEMPORAL_SECRETS_DIR:/run/secrets/temporal:ro" \
  g5-temporal-schema sh /tmp/temporal-schema.sh /run/secrets/temporal
```

Script in version hiện có của từng database, chạy setup ở version `0.0` cho database trống và update từ cây `versioned` tương ứng. Nếu persistence đã xong mà visibility còn trắng, chạy lại cùng script và hai secret file. Script đọc version từng DB trước khi quyết định bước tiếp theo. Nếu metadata dở dang hoặc version lệch pin, dừng và giữ output cùng PGDATA để đối chiếu.

### Commission và doctor

```sh
node --import tsx tools/g5-pilot.ts commission "$COMMISSION_CONFIG"
```

`commission` kiểm role graph và migration history, chạy default migration registry rồi bind deployment và hai identity bằng login provision. Recovery chỉ confirm khi đã nhận committed receipt và đọc lại gate còn đóng ở bước stage. Retry cùng input đọc lại cùng binding, custody và head. Khi log và witness thiếu một phần hoặc pin lệch, giữ cả evidence hiện có và kiểm tra với custodian.

File `production.yaml` chứa credential của hai datastore. Mount file read-only ở `/etc/temporal/config/production.yaml`. Tạo file `production-dynamic.yaml` với nội dung `{}` trong cùng thư mục config. Chạy `temporal-server --root /etc/temporal --env production start` bằng image server đã pin. Frontend nghe trên interface container. Publish duy nhất `127.0.0.1:7233:7233` trên host và để các port membership, history, matching và worker trong private network.

Tạo config doctor riêng chỉ có DSN `app` và `recovery` trong phần `database`, dùng proof còn hạn.

```sh
node --import tsx tools/g5-pilot.ts doctor "$DOCTOR_CONFIG"
```

Output thành công chứa deployment, hai subject, signed head, số receipt thấy qua tenant RLS và hai schema version cùng frontend health. Khi exit khác `0`, giữ tên check hỏng và xác minh đúng config, quyền, signed witness hoặc endpoint trước khi retry.

Khi dừng, quiesce worker rồi stop Temporal frontend và PostgreSQL. Giữ PGDATA của cả ba database, rendered config, denial log, witness và HMAC key. Khi resume, dùng cùng release pin, chạy lại schema script và `doctor`. Nghiệm thu host thật thuộc Owner.
