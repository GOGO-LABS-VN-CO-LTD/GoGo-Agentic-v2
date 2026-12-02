# G5 host preload · #232

Một request `start/codex/builder` đã duyệt, một linked worktree, một file `g5-proof.txt`.
Owner giữ custody của approval, worker attestation, Codex login và GitHub App.
Chạy CLI pilot trên Mac mini bằng `gogo-runtime`. Chạy execution preload từ
bước 3 bằng `gogo-exec` (UID 502), từ checkout candidate nằm ngoài `~/work`.
Dùng Node 22 theo `package.json`. Dừng ở bước có
**BLOCKED** cho tới khi hạ tầng hoặc quyền tương ứng sẵn sàng.

## 1. Chuẩn bị một task pilot

Chạy sau khi `commission` và `doctor` thành công. Dùng config pilot 1 mode
0600, thêm object `dispatch` gồm `runId`, `createdAt`, `grantExpiresAt`,
`namespace`, `agentId`, `approvalCapabilityId`, `repository`, `tenantRoot`,
`worktreeRoot`, `credentialRef` và `baseSha`. Chọn `grantExpiresAt` sau
`createdAt` tối đa 24 giờ. Giữ các giá trị cố định khi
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
DSN app, doctor, recovery và control. `approve` dùng DSN control để đọc pin.
Commission pilot 1 cấp membership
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
trên card.

```sh
node --import tsx --import "$G5_DISPATCH_PRELOAD" tools/g5-pilot.ts review "$G5_PILOT_CONFIG" "$GOAL_ID"
```

Trên máy riêng, từ checkout release đã duyệt, Owner nhập `GOAL_ID`, `REVIEW_ID`
và `PLAN_DIGEST` từ card đã kiểm tra. Đặt `OWNER_KEY_FILE` thành đường dẫn tới
Ed25519 private key tương ứng với public key đã pin lúc commission. Đặt
`REVIEW_EXPIRES_AT` thành `expiresAt` của card. Export năm biến trước khi ký.
Ví dụ dùng hạn 5 phút hoặc hạn của card nếu card hết hạn sớm hơn.

```sh
node --import tsx --input-type=module <<'NODE'
import { sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { canonicalDigest } from './src/contracts/digests.ts';
const { GOAL_ID, REVIEW_ID, PLAN_DIGEST, REVIEW_EXPIRES_AT, OWNER_KEY_FILE } = process.env;
if (!(GOAL_ID && REVIEW_ID && PLAN_DIGEST && REVIEW_EXPIRES_AT && OWNER_KEY_FILE)) throw new Error('missing signing inputs');
const now = Date.now();
const deadline = Math.min(Date.parse(REVIEW_EXPIRES_AT), now + 5 * 60_000);
if (!(deadline > now)) throw new Error('review expired');
const expiresAt = new Date(deadline).toISOString();
const claims = { goalId: GOAL_ID, reviewId: REVIEW_ID, planDigest: PLAN_DIGEST, expiresAt };
const payload = Buffer.from(canonicalDigest(claims), 'ascii');
const signature = sign(null, payload, readFileSync(OWNER_KEY_FILE)).toString('base64url');
process.stdout.write(JSON.stringify({ expiresAt, signature }) + '\n');
NODE
```

Chuyển `expiresAt` và `signature` qua kênh riêng cho operator. Private key
chỉ lưu trên máy Owner. Operator dùng cùng Goal, review và digest đã ký.

```sh
node --import tsx --import "$G5_DISPATCH_PRELOAD" tools/g5-pilot.ts approve "$G5_PILOT_CONFIG" \
  "$GOAL_ID" "$REVIEW_ID" "$PLAN_DIGEST" "$EXPIRES_AT" "$OWNER_SIGNATURE"
```

Sau khi approval được ghi nhận, PostgreSQL đánh dấu review ID đã dùng. Nếu
mất phản hồi, đối chiếu receipt đã ghi trước khi mở review mới. Lưu approval
ID từ `event.reference.evidenceId` và policy version của approval grant từ
deployment. Worker dùng proof worker, cùng run, digest và epoch từ card.

```sh
node --import tsx --import "$G5_DISPATCH_PRELOAD" tools/g5-pilot.ts await-claim "$G5_PILOT_CONFIG" "$GOAL_ID" "$PLAN_DIGEST" "$SCOPE_EPOCH"
```

Control worker xử lý approval theo thứ tự. CLI đợi có giới hạn tới
`executing`, `admission_open` và `sequence === workflow_sequence`. Receipt
gồm `path`, `planDigest`, `scopeEpoch`, `approvalId`, `requestId` và
`admitted: true`. Retry cùng binding trả cùng receipt khi claim còn hợp lệ.
Mốc pilot 2 dừng tại dispatchability. Bước 3 bắt đầu lượt pilot 3.

Khi Owner từ chối hoặc pilot kết thúc, dừng nhận việc mới và thu hồi cả hai
builder grant. Dùng `repositoryId` nội bộ trong output `prepare` và cùng
config/run đã cấp grant. Owner cần quyền `grant.revoke` theo policy. Nếu
pilot đã chạy, áp dụng quy trình stop và kiểm chứng ở bước 4–5.

```sh
node --import tsx tools/g5-pilot.ts revoke "$G5_PILOT_CONFIG" "$GOAL_ID" "$REPOSITORY_ID"
```

Đối chiếu hai ref trong `revoked` với `builderGrants` từ output `prepare`.
Kiểm tra hai dòng `revoke_grant` tương ứng trong denial ledger. Retry
`await-claim` cùng binding phải trả `BLOCKED dispatch/repository`.
Giữ nguyên tham số khi retry để dùng lại cùng định danh thu hồi.

## 3. Operator xuất manifest và chuẩn bị host

Trusted deployment xuất JSON manifest riêng từ trạng thái đã duyệt. Nó gồm
`request` theo `ExecutionRequestSchema`, `workspace` theo
`WorkspaceManifestEntrySchema`, `subject` của builder, `agentId`, `agentGrant`,
`queueId`, `approvalGrantPolicyVersion`, `prompt` và `timeoutMs`. Gắn worktree,
session, lease ID/epoch và credential ref với binding đã provision. Dùng
[`workspaceEntry` và `createLinkedWorktree`](../src/execution/internal/worktrees.ts)
trong host workspace provisioner để tạo và bind worktree thật. Dùng home
operator làm `workspace.tenantRoot` chung cho artifacts riêng và worktree
dưới `~/work`. Bind mount RW chỉ là linked worktree của run. Prompt chỉ yêu
cầu ghi run ID đã duyệt vào `g5-proof.txt`.

Trusted worker issuer xuất `worker.json` gồm `claims` và `signature`.
Claims có `channel: "worker"`, `externalId`, `sessionId`, `subject`,
`requestDigest: canonicalDigest(manifest.request)` và `expiresAt` UTC. Đặt
`expiresAt` đủ xa để proof còn hiệu lực suốt lượt chạy và lượt replay.
Issuer ký chuỗi ASCII của `canonicalDigest(claims)` bằng Ed25519 và encode
signature base64url. Host pin public key PEM của issuer. PrincipalBroker
resolve external ID trong DB và kiểm subject, role, session, scope và policy.
**BLOCKED** nếu thiếu issuer đã xác thực worker/session hoặc deployment thiếu
workspace provisioner và live execution binding.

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
export G5_MANIFEST_PATH="$C/approved.json" G5_POLICY_PATH="$C/policy.json" G5_PG_CONFIG_PATH="$C/pg.json"
export G5_WORKER_PROOF="$C/worker.json" G5_WORKER_PUBLIC_KEY="$C/worker.pub"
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
REQ="$E/request.json"
jq -e '.request' "$G5_MANIFEST_PATH" >"$REQ"
```

Owner kiểm `guest-mount-summary.txt` trước khi tiếp tục. Entry kiểm mount thực tế và
dùng thư mục tạm trong `~/work` để xác nhận source trước khi cài binding.
PEM và Docker socket chỉ ở host. Nếu guest probe thiếu sudo, sai boot/daemon
hoặc thiếu tầm nhìn `/proc`, entry phải deny hoặc giữ quarantine nếu lỗi xảy ra sau launch.

## 4. Claim và admit task đã duyệt

Khi Goal đã `executing` và admission mở, dùng worker context đã xác thực
(`channel: 'worker'`, role `service`) qua
[scheduler của deployment](../src/scheduler/claim.ts). Gọi
`Scheduler.claim(context, { queues: [{ path, planDigest, scopeEpoch }] }, requestId)`
với `path` của plan đã duyệt. Giữ nguyên `requestId` khi retry cùng lượt claim.

Đối chiếu claim với request đã duyệt trong `$REQ`. Kiểm đủ `path` của task
(`scope`, `goalId`, `planId`, `taskId`), `planDigest`, `scopeEpoch` và `approvalId`.
Sau đó gọi `Scheduler.admit(context, claim)`. Chỉ tiếp tục khi trả `true`.
Lưu bốn giá trị đã đối chiếu và `requestId` vào evidence của lượt chạy (`$E`).

**BLOCKED trước launch** nếu thiếu route scheduler của deployment, claim trả
`null`, binding không khớp hoặc `admit` trả `false`. Không tạo claim bằng SQL.

## 5. Chạy, replay và lấy receipt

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

Chuyển riêng `request.json` và `publish.json` vào thư mục evidence trên máy
Owner để chạy GitHub readback. Token GitHub dành riêng cho sandbox với quyền
chỉ đọc là lựa chọn cho một môi trường readback riêng ngoài shell `gogo-exec`.
Đặt `E` trỏ đến thư mục chứa hai file đã chuyển.

```sh
set -eu
umask 077
: "${E:?readback evidence directory}"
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
test "$(gh api --paginate "repos/$REPO/pulls/$PR/files" --jq '.[].filename')" = g5-proof.txt
```

Quay lại shell `gogo-exec` để lấy local receipt. Lệnh Node dưới đây lọc
inventory theo path, session và attempt. Dùng PostgreSQL service đã được cấp
quyền đọc đúng tenant để đối chiếu delivery row với ledger SQLite và stop
receipt. Output lưu SHA prepared, container/image/daemon và stop evidence.

```sh
: "${G5_RECEIPT_PGSERVICE:?authorized PostgreSQL read-only service}"
export G5_RECEIPT_PGSERVICE
node --import tsx --input-type=module - "$REQ" >"$E/local-receipt.json" <<'JS'
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { canonicalDigest } from './src/contracts/digests.ts';
import { ExecutionRequestSchema, StopResultSchema } from './src/contracts/execution.ts';
import { sameRun } from './src/contracts/scope.ts';
import { InventoryRecordSchema } from './src/execution/internal/inventory.ts';
import { scopeKey } from './src/persistence/postgres.ts';
const { path, sessionId, invocationId, attemptId, leaseId, leaseEpoch, write } =
  ExecutionRequestSchema.parse(JSON.parse(readFileSync(process.argv[2], 'utf8')));
if (!write || !process.env.G5_RECEIPT_PGSERVICE || !process.env.G5_INVENTORY_ROOT || !process.env.G5_LEDGER_PATH) {
  throw new Error('g5_receipt_configuration_required');
}
const inventory = process.env.G5_INVENTORY_ROOT;
const records = readdirSync(inventory).filter(name => /^[a-f0-9-]{36}\.json$/u.test(name))
  .map(name => InventoryRecordSchema.parse(JSON.parse(readFileSync(join(inventory, name), 'utf8'))))
  .filter(record => record.attemptId === attemptId && record.sessionId === sessionId && sameRun(record.path, path));
if (records.length !== 1) throw new Error('expected one scoped attempt receipt');
const { containerId, daemonId, bootId, identity, phase, stop, slotNonce, invocationId: inventoryInvocation } = records[0];
const ledger = new DatabaseSync(process.env.G5_LEDGER_PATH, { readOnly: true });
const key = canonicalDigest({ repositoryId: Number(process.env.G5_GITHUB_REPOSITORY_ID), key: write.key });
const row = (() => {
  try { return ledger.prepare('SELECT prepared, receipt FROM g5_publish WHERE key = ?').get(key); }
  finally { ledger.close(); }
})();
if (!row?.prepared || !row.receipt) throw new Error('published_ledger_receipt_required');
const prepared = JSON.parse(row.prepared);
const published = JSON.parse(row.receipt);
const ledgerStop = StopResultSchema.parse(prepared.stop);
if (ledgerStop.outcome !== 'verified_stopped' || !stop || !identity
    || canonicalDigest(stop) !== canonicalDigest(ledgerStop) || canonicalDigest(identity) !== canonicalDigest(ledgerStop.identity)
    || !sameRun(identity.path, path) || identity.attemptId !== attemptId || identity.sessionId !== sessionId
    || identity.invocationId !== invocationId || inventoryInvocation !== invocationId || identity.slotNonce !== slotNonce
    || identity.containerId !== containerId || identity.daemonId !== daemonId || identity.bootId !== bootId) {
  throw new Error('stop_receipt_mismatch');
}
if (published.status !== 'published' || published.sha !== prepared.sha) throw new Error('published_receipt_mismatch');
const variables = { scope: scopeKey(path.scope), goal: path.goalId, plan: path.planId, task: path.taskId,
  run: path.executionRunId, action: key, attempt: attemptId };
const args = Object.entries(variables).flatMap(([name, value]) => ['-v', `${name}=${value}`]);
const delivery = JSON.parse(execFileSync('psql', ['-XqAt', '-v', 'ON_ERROR_STOP=1', ...args, '-f', '-'], {
  env: { ...process.env, PGSERVICE: process.env.G5_RECEIPT_PGSERVICE }, encoding: 'utf8', input: `
BEGIN READ ONLY;
SELECT json_build_object('leaseId', d.lease_id, 'leaseEpoch', d.lease_epoch::text,
  'sessionId', e.body->>'sessionId', 'invocationId', e.body->>'invocationId', 'body', d.body)
FROM v2.delivery_attempts AS d JOIN v2.executions AS e USING (scope_id, goal_id, plan_id, task_id, run_id)
WHERE (d.scope_id, d.goal_id, d.plan_id, d.task_id, d.run_id, d.action_id, d.attempt_id)
    = (:'scope', :'goal', :'plan', :'task', :'run', :'action', :'attempt');
COMMIT;
`,
}));
if (delivery.leaseId !== leaseId || delivery.leaseEpoch !== String(leaseEpoch) || delivery.sessionId !== sessionId
    || delivery.invocationId !== invocationId || canonicalDigest(delivery.body) !== canonicalDigest({
      version: 1, kind: 'g5_publish', intent: prepared.intent, sha: prepared.sha,
    })) throw new Error('delivery_receipt_mismatch');
console.log(JSON.stringify({ attemptId, leaseId: delivery.leaseId, leaseEpoch: Number(delivery.leaseEpoch), writeKey: write.key,
  containerId, daemonId, bootId, imageId: identity.imageId, phase, stop: ledgerStop.outcome,
  hostProcesses: ledgerStop.observation.hostProcesses, preparedSha: prepared.sha, published }));
JS
jq -e --arg sha "$SHA" '.stop == "verified_stopped" and .hostProcesses == 0 and .preparedSha == $sha' "$E/local-receipt.json"
```

## 6. Reconcile lease

Admission retry của chính entry tiếp tục `reconcileFinished` trên record
`stopped` hoặc `exited` với cùng host/boot/daemon. Sau stop đã xác minh,
[`WorkspaceLeaseCoordinator.recordStop`](../src/execution/internal/workspace-leases.ts)
đối chiếu binding và receipt trước release. Operator dùng PostgreSQL service đã cấu hình quyền đọc đúng tenant. Đối chiếu
`attemptId`, `leaseId` và `leaseEpoch` với receipt.

```sh
: "${G5_RECEIPT_PGSERVICE:?authorized PostgreSQL read-only service}"
PGSERVICE="$G5_RECEIPT_PGSERVICE" psql -X -v ON_ERROR_STOP=1 \
  -v attempt="$(jq -er '.attemptId' "$REQ")" -v lease="$(jq -er '.leaseId' "$REQ")" \
  -v epoch="$(jq -er '.leaseEpoch' "$REQ")" -v run="$(jq -er '.path.executionRunId' "$REQ")" \
  >"$E/lease.txt" <<'SQL'
BEGIN READ ONLY;
SELECT l.lease_id, l.epoch, l.state, l.launch_intent, l.launch_started,
       e.run_id, e.body->>'invocationId' AS invocation_id
FROM v2.leases AS l JOIN v2.executions AS e USING (scope_id, goal_id, plan_id, task_id, run_id)
WHERE l.launch_intent = :'attempt' AND l.lease_id = :'lease'
  AND l.epoch = :'epoch' AND e.run_id = :'run';
COMMIT;
SQL
```

Ca publish cần đúng một hàng và `state=released`. Quan sát writer thứ hai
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

Chạy `commission` và `doctor` từ checkout đã duyệt bằng tài khoản hệ thống `gogo-runtime`. Tài khoản này sở hữu config, secret và public-key file, mode `0600` hoặc `0400`. Dùng đường dẫn tuyệt đối. Đặt thư mục denial journal, witness và HMAC key ngoài `~/work` của `gogo-runtime` và `/Users/gogo-exec/work` chia sẻ vào VM G5, bao gồm cả đích khi phân giải symlink. Giữ custody ngoài PGDATA, Temporal data và backup set dùng để restore database. Chuẩn bị thư mục custody trống mode `0700`, file key nhị phân ít nhất 32 byte và một đường dẫn witness chưa tồn tại trong thư mục riêng được bảo vệ. Giữ bản sao custody độc lập. Journal và witness do `commission` tạo.

Cấu hình JSON có các trường sau.

| Trường | Giá trị |
| --- | --- |
| `environmentId`, `rolePolicy`, `policyDigest`, `scope` | ID deployment, RolePolicy đã duyệt, digest từ `rolePolicyDigest(rolePolicy)` và Product scope đầy đủ. |
| `identities.owner`, `identities.worker` | Mỗi binding có `subject` gồm `actorId` và `principalId`, `externalId`, `epoch` và `proofFile`. Worker luôn cần `publicKeyFile`. Owner chỉ cần trường này lúc commission. Dùng hai subject, identity và signing key riêng. |
| `database` | Từng giá trị trỏ tới file DSN PostgreSQL một dòng có username và password. Cả bộ trỏ vào cùng host loopback (`127.0.0.1`, `[::1]` hoặc `localhost`), port và database runtime. Bỏ query params và fragment khỏi DSN. Dùng percent-encoding cho ký tự đặc biệt trong password. Commission gửi SCRAM-SHA-256 verifier khi tạo role. |
| `custody` | `directory`, `witness` và `keyFile`. |
| `inventory` | `artifact` là inventory bytes canonical và `signature` là Ed25519 detached signature nhị phân. Inventory rỗng cũng phải ký. |
| `temporal` | `serverDbHost`, `serverDbPort` cho server trên private network. `probeDbHost` nhận `127.0.0.1`, `::1` hoặc `localhost`. Dùng `probeDbPort` và `frontendAddress` loopback (ví dụ `127.0.0.1:7233`). `configFile` trỏ tới `production.yaml`. Mỗi phần `persistence` và `visibility` có `version` lấy từ schema script, `passwordFile` dành cho commission và `probePasswordFile` dành cho doctor. |

| Key DSN | Login |
| --- | --- |
| `bootstrap` | Cluster bootstrap admin, dùng trong cửa sổ commission. |
| `migrator` | `g5_migrate` |
| `provision` | `g5_provision` |
| `control` | `g5_control` |
| `app` | `g5_exec_app` |
| `recovery` | `g5_recovery` |
| `verifier` | `g5_inventory_verifier` |
| `doctor` | `g5_doctor`, chỉ đọc recovery gate và Owner key pin |

Mỗi proof file chứa `{ claims, signature }`. Claims gồm `channel` (`cli` cho Owner, `worker` cho service worker), `externalId`, `sessionId`, `subject`, `scope`, `environmentId`, `policyDigest`, `expiresAt` theo ISO UTC. Tại thời điểm kiểm tra, proof phải còn hiệu lực và còn tối đa 30 phút. Signer được Owner duyệt ký ASCII của `canonicalDigest(claims)` bằng Ed25519. Mã hóa signature bằng base64url và lưu public key tương ứng dưới dạng PEM SPKI. Operator xác minh nguồn public key trước commission lần đầu.

Commission lưu DER SPKI Owner và SHA-256 của key vào `v2.g5_owner_key_pin` cùng lúc provision deployment và identity. Với pin chỉ có digest, chạy lại commission với đúng public key đã xác minh để bổ sung DER. Doctor dùng key từ pin nếu config bỏ `publicKeyFile`. Với config cũ, doctor đối chiếu file với digest đã lưu. Các lệnh dispatch lấy key từ pin trong database. Khi restore, giữ pin trong bản sao database và đối chiếu với key đã xác minh trước khi mở lại pilot.

API cho #263 là `verifyG5OwnerApproval(sql, environmentId, key, expected, proof)` trong `src/persistence/g5-owner-key.ts`. Dùng connection có quyền đọc pin và lấy `expected` từ goal, review và plan hiện hành. Owner ký off-host ASCII của `canonicalDigest(claims)`, với claims `{ goalId, reviewId, planDigest, expiresAt }`. Gửi proof `{ claims, signature }` với signature base64url và expiry còn tối đa 5 phút. Helper kiểm pin, hiệu lực, signature và sự khớp của ba ID/digest trước khi caller cho phép approve.

Cài production inventory pin tại `/etc/gogo/brain/inventory-pin.json`, file root:root `0444` trong thư mục root:root `0755` trên read-only mount. Pin chứa `environment_id`, `inventory_digest`, `public_key_spki` và `key_id`. Áp dụng quy trình custody và ký inventory hiện hành. [Persistence runbook](persistence.md#restore-custody-and-erasure)

Dùng checkout và preload đã được Owner duyệt. Giữ Owner proof, DSN và đường chạy command trong môi trường operator tin cậy, tách khỏi môi trường chạy code của builder.

### Khởi tạo hai schema Temporal

Dùng đúng cặp image `1.32.2` với digest từ release. [Temporal pins](../src/temporal/topology.ts)

Build image chạy schema từ thư mục repo. Dockerfile dùng hai image đã preload và pin digest trong [guest lockfile](../tools/trusted-admission/guest-image/inputs.lock.json). PG17 cung cấp `psql`, còn Temporal admin-tools cung cấp `temporal-sql-tool` và cây schema PostgreSQL.

```sh
docker build --network=none \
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

Sau khi tạo schema, bootstrap operator tạo hai login `temporal_persistence_probe` và `temporal_visibility_probe` với password riêng. Dùng `\password` trong `psql` với `password_encryption = 'scram-sha-256'` để đặt password. Với mỗi login, cấp `CONNECT` vào database tương ứng, rồi trong database đó cấp `USAGE` trên schema `public` và `SELECT` trên `public.schema_version`. Giữ hai login độc lập với các role sở hữu datastore và lưu password vào hai file probe.

### Commission và doctor

```sh
node --import tsx tools/g5-pilot.ts commission "$COMMISSION_CONFIG"
```

`commission` kiểm role graph và migration history, chạy default migration registry rồi bind deployment và hai identity bằng login provision. Recovery chỉ confirm khi đã nhận committed receipt và đọc lại gate còn đóng ở bước stage. Retry cùng input đọc lại cùng binding, custody và head. Khi log và witness thiếu một phần hoặc pin lệch, giữ cả evidence hiện có và kiểm tra với custodian.

File `production.yaml` chứa credential của hai datastore. Mount file read-only ở `/etc/temporal/config/production.yaml`. Tạo file `production-dynamic.yaml` với nội dung `{}` trong cùng thư mục config. Chạy `temporal-server --root /etc/temporal --env production start` bằng image server đã pin. Frontend nghe trên interface container. Publish duy nhất `127.0.0.1:7233:7233` trên host và để các port membership, history, matching và worker trong private network.

Tạo config doctor riêng với DSN `app` để kiểm tra receipt qua tenant RLS, DSN `doctor` để đọc gate và pin, hai `probePasswordFile` để đọc schema version và proof còn hạn.

```sh
node --import tsx tools/g5-pilot.ts doctor "$DOCTOR_CONFIG"
```

Output thành công chứa deployment, hai subject, signed head, số receipt thấy qua tenant RLS và hai schema version cùng frontend health. Khi exit khác `0`, giữ tên check hỏng và xác minh đúng config, quyền, signed witness hoặc endpoint trước khi retry.

Khi dừng, quiesce worker rồi stop Temporal frontend và PostgreSQL. Giữ PGDATA của cả ba database, rendered config, denial log, witness và HMAC key. Khi resume, dùng cùng release pin, chạy lại schema script và `doctor`. Nghiệm thu host thật thuộc Owner.

Suite PostgreSQL + pgvector giữ timeout tổng 15 phút. Khi Fable kiểm tra lần tăng từ 7 lên 15 phút, lượt đỏ vẫn tiếp tục qua các bước restore và job của head `9279cc6` hoàn tất sau 5 phút 4 giây.
