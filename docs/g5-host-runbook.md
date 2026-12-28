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

[`g5-pilot-dispatch-preload.ts`](../src/entry/g5-pilot-dispatch-preload.ts)
đăng ký adapter cho `g5-macmini-pilot`, với remote `origin` là HTTPS của
`GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox`. Custodian đưa hai SHA-256
đã duyệt qua kênh độc lập cho `gogo-runtime`, ứng với dispatch preload và
preload cung cấp planning services. Giữ cả hai module cùng các import trong
thư mục release đã xác minh, do host custodian quản lý. Đặt thư mục release,
thư mục cha và dependency tree ở chế độ chỉ đọc đối với `gogo-runtime`,
`gogo-exec`, `gogo-admission` và workload. Chạy từ thư mục gốc của
release đã xác minh. Wrapper kiểm SHA-256 và đường dẫn vật lý của preload.
Node kiểm đường dẫn vật lý của các dependency khi resolve.
`cancel-attempt` và `relay-notices` chỉ nạp dispatch preload. Hai lệnh
này bỏ qua file và pin của planning services.

```sh
export G5_DISPATCH_PRELOAD="$PWD/src/entry/g5-pilot-dispatch-preload.ts"
export G5_DISPATCH_PRELOAD_SHA256="$APPROVED_DISPATCH_SHA256"
export G5_DISPATCH_SERVICES="$PWD/src/entry/g5-pilot-planning-services.ts"
export G5_DISPATCH_SERVICES_SHA256="$APPROVED_SERVICES_SHA256"
export G5_APPROVED_CUSTODY_PLAN="$G5_TENANT_ROOT/custody-plan.json"
export G5_APPROVED_CUSTODY_DIGEST="$OWNER_APPROVED_CUSTODY_DIGEST"
export G5_OWNER_NOTICE_INBOX="$G5_TENANT_ROOT/owner-notices"
install -d -m 0700 "$G5_OWNER_NOTICE_INBOX"
```

`G5_TENANT_ROOT` là `dispatch.tenantRoot`, thư mục inbox thuộc `gogo-runtime`
và nằm ngoài worktree root. Owner nhận notice qua kênh vận hành đọc inbox này.
Adapter ACK khi file của đúng event ID đã được ghi đầy đủ và sync. Giữ file
để đối chiếu nếu Temporal gửi lại cùng event.

Khi dùng `bind-telegram`, Owner duyệt trường `telegram` trong custody plan
trước khi pin digest. Trường này chứa `botId`, `chatId`, `topicId`, `ownerUserId`,
`createdAt` và `grantExpiresAt`. CLI đối chiếu bốn ID với `dispatch.telegram`
và hai mốc thời gian với `dispatch` trước khi mở provision DSN.
Retry yêu cầu grant do lệnh tạo có cùng cửa sổ thời gian đã duyệt.
Telegram catalog readback cần migration `0097_telegram_catalog_read.sql`.
`commission` áp dụng migration này qua registry chuẩn.

Intake Telegram (#269) dùng profile `telegram-v4` (v3 thêm `goal.create` cho
`gogo_telegram`). Owner duyệt trường `telegramIntake` trong custody plan: `botId`,
`chatId`, `ownerUserId`, `repository`, `baseRef`, `allowedPaths`. Lệnh
`g5-pilot bind-telegram-intake <config>` ghi một route active cho mỗi chat, poll
operator và identity Telegram của Owner. Lệnh không tạo Goal, binding hay grant;
membership Owner cần purpose `command` và `planning`. Route khác hoặc đã thu hồi thì
lệnh dừng ở `telegram_intake_conflict`. Config host dùng `intake` thay cho `runId`,
`route`, `reviewRef`, `grants`. Host chỉ poll khi route trong DB khớp config. Khi
mất route, host dừng ở `telegram_host_route_lost` trước `getUpdates`. Ở A1, yêu cầu
hợp lệ tạo đúng một Goal (#376 A2, migration 0100): Goal id `tg-<digest>` suy từ
môi trường, route, chat và Topic; lệnh tạo đi qua `executeCreateRequest` với namespace
`telegram-intake` (CLI và `reviseRequest` không dùng được namespace này). Cùng
transaction ghi grant tạo 15 phút (definer `telegram_intake_create_grant`) và binding
Topic không review (`bind_telegram_intake_goal`); Topic đó thành Topic của Goal. Sau đó
host gọi `wake` nếu có (host Telegram hiện chưa có Temporal client, Goal ở trạng thái
chờ flush), rồi trả lời `telegram_intake_goal_created`. Restart giữa commit và câu trả
lời thì lần replay thấy binding đã commit và chỉ gửi tiếp câu trả lời, không xin lại
grant tạo. Câu trả lời chỉ gửi khi binding còn active (thu hồi binding cũng lấy fence
của bot). Topic từng có binding, kể cả đã thu hồi, không được intake gắn lại. Nếu yêu cầu bị từ chối sau claim khi Topic chưa có Goal, host ghi `rejected`, giữ claim, đóng Topic rồi yêu cầu Owner mở Topic mới. Bot cần quyền quản trị `can_manage_topics` và quyền gửi tin trong Topic. Lỗi đóng Topic vẫn cho phép thử gửi hướng dẫn. Xem `close_result` và `reply_state` trên claim khi cần đối soát ACK. Tin hay nút bấm sau đó trong Topic của Goal vẫn bị bỏ qua như A1 (lane Goal chưa nhận lệnh).
Host đang ở v3 lên v4 bằng `transition-telegram-policy` có Owner ký; CLI chỉ nhận hai
bước mặc định → v3 và v3 → v4. Mỗi Topic nhận một yêu cầu: tin đầu tiên hợp lệ giữ
Topic, tin sau trong Topic đó bị bỏ qua (kể cả khi Topic đã thuộc Product khác). Sau
restart, update đã giữ Topic không gửi lại câu trả lời. `repo:` không rõ thì bot hỏi
lại bằng `telegram_intake_repo_unclear`. Khi bot đã có Goal binding active ở bất kỳ
Product nào, intake dừng ở `telegram_intake_bot_bound` trước `getUpdates` để không
lấy mất update của Goal đang chạy.

Module services đã duyệt nối OpenRouter planner với Claude critic qua
`configurePilotPlanning()`. Provision và planning cùng suy window từ `dispatch.runId`. Với run dạng `pilot-<suffix>`, window là `w-<suffix>`. Các run ID khác dùng `run-` nối với `canonicalDigest(runId)`.
Custodian dùng config của run và file JSON mode `0600` chứa điều khoản đã được
Owner duyệt. Chạy lệnh từ release đã duyệt bằng tài khoản `gogo-runtime` có
quyền đọc `database.provision` (`g5_provision`). Runtime database cần migration
`0063_g5_planning_window_readback.sql` để đối chiếu khi retry.

```sh
node --import tsx tools/g5-pilot.ts provision-planning-window "$G5_PILOT_CONFIG" "$APPROVED_WINDOW_FILE"
```

File JSON chứa `startsAt` và `endsAt` theo ISO 8601, `maxCalls`,
`openRouterCapMicros`, `openRouterSecretRef` và `claudeSecretRef`. Điền đường
dẫn reference đã duyệt vào hai trường `SecretRef`. Khung giờ phải nối tiếp
nhau theo ràng buộc của PostgreSQL. Nếu có trường `window` hoặc biến `G5_PILOT_WINDOW`, giá trị phải khớp window suy từ run.

Lệnh ghi window và enable hai manifest read-only `reasoning-launcher-openrouter`
và `reasoning-launcher-claude` trong một transaction với role `v2_provision`.
Version là `launcher-v1:` nối với `canonicalDigest(window)`. Retry đối chiếu
điều khoản window, body, digest và enablement của từng manifest. Lệnh rollback
khi có xung đột.

Trong custody plan đã được Owner duyệt, cấp
`effect.preplan_read` cho planner, `criticPreplanRead` cho critic và grant
`evidence.read` / `evidence.export` cho đúng principal. Cả hai launcher grant
dùng purpose `reason`, action `read` và export consent. Worker cần các
purpose `reason` và `verify`. PostgreSQL kiểm lại grant, tool manifest và
reasoning window trên từng lượt. Window G3 phải đủ năm call, trong đó planner
reserve 425.984 micro-USD và bốn lượt Claude dùng quota của login riêng.

| Cấu hình services | Giá trị |
|---|---|
| `G5_PILOT_GATE_FILE` | Đường dẫn vật lý tuyệt đối tới gate `root:wheel` mode `0644` trong thư mục `root:wheel` mode `0755`. |
| `G5_PILOT_OPENROUTER_KEY`, `G5_PILOT_CLAUDE_TOKEN` | Đường dẫn tuyệt đối tới OpenRouter key và Claude OAuth token file riêng. |
| `G5_PILOT_ARTIFACT_KEY`, `G5_PILOT_ARTIFACT_KEY_ID` | File chứa 32 byte mã hóa base64url và key ID đã provision cho evidence/readback. |
| `G5_PILOT_WINDOW`, `G5_PILOT_COST_CENTER`, `G5_PILOT_BILLING_ACCOUNT`, `G5_PILOT_CRITIC_SKILL` | Window, cost center, billing account và SHA-256 của critic skill đã duyệt. |
| `G5_PILOT_DOCKER_BINARY`, `G5_PILOT_COLIMA_BINARY` | Đường dẫn tuyệt đối tới binary do operator quản lý. |
| `G5_PILOT_CRITIC_DAEMON`, `G5_DAEMON_ID` | Docker daemon ID đã xác minh của runtime và của execution. Hai ID phải khác nhau. |
| `G5_PILOT_CRITIC_IMAGE`, `G5_PILOT_EGRESS_IMAGE`, `G5_PILOT_EGRESS_PREFIX` | Agent image, egress image ghim digest và prefix của Claude egress sidecar. Preload image và chạy egress sidecar trên daemon runtime. |

Custodian dùng `visudo` để cấp cho `gogo-runtime` đúng lệnh đọc ID daemon
dưới tài khoản `gogo-exec`. Thay `/path/to/docker` bằng đường dẫn vật lý của
`G5_PILOT_DOCKER_BINARY` trong cây thư mục do custodian quản lý.

```sudoers
gogo-runtime ALL=(gogo-exec) NOPASSWD: NOSETENV: /path/to/docker --host unix\:///Users/gogo-exec/.colima/g5/docker.sock info --format {{.ID}}
```

Giữ `env_reset` và loại các biến `DOCKER_*` khỏi môi trường qua sudo.
Runtime chỉ cần quyền chạy đúng lệnh trên. Giữ socket execution riêng cho
`gogo-exec`. Khi probe lỗi, hết hạn hoặc ID khác route đã bind, readiness
trả `blocked`.

Trước khi mở planning gate, chạy từ release đã pin dưới tài khoản
`gogo-runtime`, với cùng runtime env dùng cho `prepare`.

```sh
/bin/sh deploy/g5/host/g5-pilot.sh execution-preflight
```

Chỉ mở gate sau khi lệnh trả receipt `daemonId` khớp deployment.
`BLOCKED pilot_execution_runtime` báo UID không hợp lệ,
`pilot_execution_binary` báo không đọc được đường dẫn binary vật lý,
`pilot_execution_probe` báo lệnh sudo thất bại hoặc không đọc được ID,
và `pilot_execution_daemon` báo sai ID.

Cất credential trong thư mục runtime `0700`, file `0600`, ngoài checkout,
tenant handoff, backup và mọi VM share. Dùng đường dẫn thật, với từng thành
phần là thư mục thật. Runtime đọc credential qua file descriptor đã kiểm
UID, mode và inode. Colima chạy dưới `gogo-runtime` với profile `g5rt`
và `--mount none`. Kiểm mount thực tế trong guest và giữ socket
`~/.colima/g5rt/docker.sock` trong thư mục profile `0700`. Claude chỉ nhận
token trong credential volume tạm của lượt. Turn dùng container read-only,
không tool/MCP, tắt session persistence và Docker logging. Launcher kiểm
container và volume vắng mặt trước khi xác nhận readback.

Owner dùng tài khoản quản trị để tạo thư mục và thay gate nguyên tử. Chạy
với `closed` khi provision và khi dừng pilot. Dùng `open` khi Owner
cho phép chạy. Runtime cần quyền đọc file và traverse thư mục. Giữ
các thư mục cha thuộc root, cấm ghi qua group, other và ACL của runtime.
`gogo-runtime` chỉ đọc gate và không có quyền sudo để đổi gate.

```sh
sudo install -d -o root -g wheel -m 0755 /private/etc/g5-pilot
sudo /bin/sh -eu -c '
  case "$1" in open|closed) ;; *) exit 1 ;; esac
  gate=/private/etc/g5-pilot/planning-gate
  tmp=$(mktemp "${gate}.XXXXXX")
  trap "rm -f \"\$tmp\"" EXIT
  printf "%s\n" "$1" > "$tmp"
  chown root:wheel "$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$gate"
' sh closed
export G5_PILOT_GATE_FILE=/private/etc/g5-pilot/planning-gate
```

File thiếu, sai custody, lỗi đọc hoặc nội dung khác `open` đều đóng gate.

Trước khi kích hoạt Brain, installation owner cấp `goal_read` cho assigned reader trên đúng Goal scope được giao. Dùng identity của reader để xác minh quyền đọc đúng Goal đó, Brain grant trên Brain được giao và artifact ACL trên artifact cần đọc. Chỉ kích hoạt khi cả ba quyền đã được xác minh.

Commission membership `g5-readiness`, grant tạo/đọc Goal, publish, Owner
review, issue root grant và ordered admission qua deployment policy.
`prepare` cần proof Owner/worker và DSN app, doctor, recovery, control,
provision. Dùng `pilotPlanPath(config, runId)` để lấy đúng Goal/plan path.
Temporal namespace dành riêng cho pilot. File custody mode `0400` hoặc
`0600` thuộc `gogo-runtime`, với digest được Owner xác minh.

```sh
/bin/sh deploy/g5/host/g5-pilot.sh prepare "$G5_PILOT_CONFIG"
```

CLI dùng một lượt planner và bốn slot `ba`, `architecture`, `qa`,
`security` theo thứ tự. Giới hạn là 45 giây mỗi lượt, 120 giây cho
critique và 180 giây cho planning, tính cả retry. `prepare` thành công
khi Temporal ở `awaiting_approval` với admission đóng. Giữ `runId` để
đối chiếu cùng plan digest, scope epoch, verdict và số call/charge khi
replay. Chạy relay độc lập theo lịch vận hành cho config từng run, kể cả
khi `prepare` hết 180 giây hoặc gate đã đóng. Dùng worker proof hiện hành
cho cùng principal của run. Relay phát lại các event có `delivered_at IS NULL`
vào Owner inbox với event ID ban đầu và ghi ACK sau khi inbox đã sync.

```sh
/bin/sh deploy/g5/host/g5-pilot.sh relay-notices "$G5_PILOT_CONFIG"
```

Lượt có outcome chưa rõ giữ reservation để reconciliation. Nếu launcher
chưa xác minh container và credential volume đã biến mất, lease trong
PostgreSQL vẫn mở.

Khi cần đóng gate, thay file gate nguyên tử thành `closed` với cùng owner
và mode, rồi chờ CLI và launcher drain. Đối chiếu lease, usage, inventory
credential và xác minh container/volume đã biến mất. Kiểm tra lại
inventory trên daemon runtime khi CLI bị mất trước khi có terminal receipt,
giữ reservation đang chờ đối soát. Xoay credential bằng file mới đúng
custody, revoke token cũ ở provider và kiểm pin/profile trước khi chạy
run canary mới. Đường `cancel-attempt` vẫn dùng dispatch preload và grant
hủy của execution.

Trước khi dùng credential thật, ghi kết quả chín phép thử từ
`gogo-exec`, `gogo-admission` và workload container với token file,
runtime socket và critic volume khi từng tài nguyên đang tồn tại. Mỗi
phép thử phải bị từ chối. Kiểm mount, env, argv và log bằng canary và
đối chiếu volume đã bị xóa sau lượt. Bằng chứng host gồm hai model pin
được provider báo, một planner settlement, bốn session/invocation
Claude riêng, đúng request/output digest, replay counts và Temporal
`awaiting_approval` với zero workload.

## 2. Owner duyệt và worker claim

Owner chạy `review` với `goalId` từ output `prepare`. Kiểm task, scope,
installation, hai repository ID, base SHA/ref, `g5-proof.txt` và hai grant refs
trên card.

```sh
/bin/sh deploy/g5/host/g5-pilot.sh review "$G5_PILOT_CONFIG" "$GOAL_ID"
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
/bin/sh deploy/g5/host/g5-pilot.sh approve "$G5_PILOT_CONFIG" \
  "$GOAL_ID" "$REVIEW_ID" "$PLAN_DIGEST" "$EXPIRES_AT" "$OWNER_SIGNATURE"
```

Sau khi approval được ghi nhận, PostgreSQL đánh dấu review ID đã dùng. Nếu
mất phản hồi, đối chiếu receipt đã ghi trước khi mở review mới. Lưu approval
ID từ `event.reference.evidenceId` và policy version của approval grant từ
deployment. Worker dùng proof worker, cùng run, digest và epoch từ card.

Đặt `G5_CLAIM_REQUEST_FILE` thành đường dẫn riêng cho lượt claim trong thư
mục operator đã bảo vệ ngoài `~/work`. Lệnh lưu ID trước khi gọi CLI lần đầu.
Khi retry, trỏ lại cùng file. Khi reassignment, chọn đường dẫn file mới để
tạo ID mới và giữ lại file của lượt cũ.

```sh
: "${G5_CLAIM_REQUEST_FILE:?claim ID file for this turn}"
if [ ! -e "$G5_CLAIM_REQUEST_FILE" ]; then
  (umask 077; set -C; node -p 'require("node:crypto").randomUUID()' >"$G5_CLAIM_REQUEST_FILE") || exit 1
fi
CLAIM_REQUEST_ID="$(cat "$G5_CLAIM_REQUEST_FILE")"
```

Trước `await-claim`, đọc trạng thái Run theo approval ID đã lưu.

```sh
/bin/sh deploy/g5/host/g5-pilot.sh run-card "$G5_PILOT_CONFIG" "$GOAL_ID" "$APPROVAL_ID"
```

Nếu CLI trả `signature_required`, chuyển `card` mới cho Owner để đối chiếu.
Owner tạo claims gồm `goalId`, `reviewId` và `planDigest` từ card mới,
`action: "run"` và `expiresAt` còn hiệu lực trong cửa sổ card. Chạy
`tools/g5-owner-sign.ts run` theo cách ký approval ở trên. Operator
nạp chữ ký riêng và gửi qua CLI bằng review ID mới.

```sh
/bin/sh deploy/g5/host/g5-pilot.sh run "$G5_PILOT_CONFIG" \
  "$GOAL_ID" "$RUN_REVIEW_ID" "$PLAN_DIGEST" "$RUN_EXPIRES_AT" "$RUN_SIGNATURE"
```

Nếu mất phản hồi khi gửi `run`, gọi lại `run-card` để đọc xác nhận đã
commit. Tiếp tục khi receipt `run` thành công hoặc `run-card` trả
`confirmed` hay `not_required`. Dùng lại file claim ID đã lưu.

```sh
/bin/sh deploy/g5/host/g5-pilot.sh await-claim "$G5_PILOT_CONFIG" \
  "$GOAL_ID" "$PLAN_DIGEST" "$SCOPE_EPOCH" "${CLAIM_REQUEST_ID:?saved claim ID}"
```

Control worker xử lý approval theo thứ tự. CLI đợi có giới hạn tới
`executing`, `admission_open` và `sequence === workflow_sequence`. Receipt
gồm `path`, `planDigest`, `scopeEpoch`, `approvalId`, `requestId` và
`admitted: true`. Retry cùng binding trả cùng receipt khi claim còn hợp lệ.
TTL để lấy lease là **10 phút** tính từ lúc `await-claim` ghi claim vào
PostgreSQL lần đầu. Retry cùng ID giữ nguyên deadline. Nếu claim hết hạn
trước khi lấy lease, execution trả `approval_required`. Sau khi xác minh
chưa có lease và approval vẫn hiệu lực, tạo file `G5_CLAIM_REQUEST_FILE` mới,
chạy lại `await-claim` với ID mới rồi chạy `export` và `attest` cho ID đó.
Giữ file ID và receipt cũ để đối chiếu. Nếu đã có lease, xử lý theo bước 5–6.

`request_id` là bearer ID trong scope vì service worker cùng scope có thể
đọc claim qua RLS. Trusted caller chỉ dùng ID của chính lượt claim mình đã
lưu và giữ file ID trong thư mục operator được bảo vệ. Temporal Scheduler
Activity hiện chỉ chạy trong fixture integration. Khi nối execution
production, caller Temporal phải giữ nguyên `requestId` do Activity trả về
trong `ExecutionRequest.claimRequestId` qua mọi retry.

Mốc pilot 2 dừng tại dispatchability. Bước 3 bắt đầu lượt pilot 3.

Khi Owner từ chối hoặc pilot kết thúc, dừng nhận việc mới và thu hồi cả hai
builder grant. Dùng `repositoryId` nội bộ trong output `prepare` và cùng
config/run đã cấp grant. RolePolicy ở §7 cấp `grant.revoke` cho `g5-owner`
qua `cli` với role `owner` và purpose `access-control`. Nếu
pilot đã chạy, áp dụng quy trình stop và kiểm chứng ở bước 5–6.

```sh
node --import tsx tools/g5-pilot.ts revoke "$G5_PILOT_CONFIG" "$GOAL_ID" "$REPOSITORY_ID"
```

Đối chiếu hai ref trong `revoked` với `builderGrants` từ output `prepare`.
Sau một lần gia hạn LC-T4, `revoked` còn có ref của từng successor builder.
Kiểm tra hai dòng `revoke_grant` tương ứng trong denial ledger. Retry
`await-claim` với cùng binding và ID khi claim còn hạn phải trả `BLOCKED dispatch/repository`.
Giữ nguyên tham số khi retry để dùng lại cùng định danh thu hồi.

## 3. Operator xuất manifest và chuẩn bị host

Thêm `dispatch.attempt` vào config với `queueId`, `leaseEpoch`,
`workerProofPublicKey`, `inventoryRoot`, `ledgerPath`, `hostId`, `bootId`
và `daemonId`. Dùng đường dẫn tuyệt đối cho public key, inventory và ledger.
Dùng home operator làm `tenantRoot` và đặt `worktreeRoot` dưới `~/work`.
Chọn lease epoch cao hơn các lease trước của worktree trong tenant.

`export` kiểm claim đã lưu, approval và grant hiện hành. CLI dùng lại ID
của run, attempt và lease khi retry. Khi thiếu binding, adapter chỉ ghi
isolation của manifest bằng DSN `database.provision` của login `g5_provision`.
CLI đọc lại binding qua `g5_exec_app` trước khi trả đường dẫn. Manifest và
request nằm trong `g5-attempts` ngoài `~/work`, với mode 0600. Workload chỉ
được yêu cầu ghi run ID và một newline vào `g5-proof.txt`.

Sau migration 0057, custodian do Owner chỉ định cấp key ngẫu nhiên 32 byte
riêng cho stop authority. Ghi tên người cấp, `environmentId` và thời điểm
bàn giao vào hồ sơ vận hành. Dùng kết nối provision với tham số bind để ghi
`INSERT INTO v2.g5_stop_authority(environment_id,secret) VALUES ($1,$2)`
với `environmentId` và key dạng `bytea`. Đặt cùng key dạng binary tại
`$C/stop-authority.key`, owner `gogo-exec`, mode 0600, ngoài `~/work`.

Trước lượt chạy đầu, `gogo-exec` tính SHA-256 từ đúng file được cấu hình qua
`G5_STOP_AUTHORITY_KEY`. Custodian dùng kết nối quản trị đã được Owner cấp
quyền đọc (`v2_owner`, với `v2.environment` đặt thành `environmentId` đã
provision). Bind `$1` là `environmentId` và `$2` là trường hex đầu tiên trong
output của `shasum -a 256 < "$G5_STOP_AUTHORITY_KEY"`.

```sql
SELECT encode(sha256(secret), 'hex') = $2 AS key_matches
FROM v2.g5_stop_authority
WHERE environment_id = $1;
```

Chỉ chạy khi truy vấn trả đúng một dòng `key_matches = true`. **BLOCKED**
nếu thiếu quyền đọc, thiếu dòng hoặc key lệch. Chỉ lưu kết quả đối chiếu vào
evidence. Provision role chỉ có `INSERT`, nên key không thể xoay tại chỗ.
Khi cần thay key, provision environment mới hoặc dùng migration riêng đã
được Owner duyệt. Cấp key theo quy trình trên và kiểm tra lại trước khi chạy.

### Bàn giao chữ ký attempt cho Owner off-host

`gogo-runtime` xuất manifest rồi tạo gói review. Chọn `EXPIRES_AT` UTC
còn hiệu lực suốt lúc bàn giao, chạy và replay, tối đa 10 phút tính từ khi
xuất. Bản `issuer-review.json` cố định `expiresAt` cho claim ID hiện tại.
Giữ nguyên giá trị khi retry. Nếu Owner ký không kịp, làm theo quy trình tạo
claim ID mới ở bước 2. Tạo `$G5_TENANT_ROOT/g5-attestation-handoff` với mode
0700, thuộc UID `gogo-runtime`, và đặt `G5_HANDOFF` tới thư mục này.

```sh
CLAIM_REQUEST_ID="$(cat "$G5_CLAIM_REQUEST_FILE")"
run_pilot() {
  verb="$1"
  shift
  /bin/sh deploy/g5/host/g5-pilot.sh "$verb" "$G5_PILOT_CONFIG" \
    "$GOAL_ID" "$PLAN_DIGEST" "$SCOPE_EPOCH" "${CLAIM_REQUEST_ID:?saved claim ID}" "$@"
}
EXPORT_JSON="$(run_pilot export)"
export G5_MANIFEST_PATH="$(printf '%s' "$EXPORT_JSON" | jq -er '.manifestFile')"
REQ="$(printf '%s' "$EXPORT_JSON" | jq -er '.requestFile')"
run_pilot attest-export "$EXPIRES_AT" --out "$G5_HANDOFF/attempt-review.json"
```

Operator gửi `attempt-review.json` sang máy Owner qua kênh riêng đã xác minh.
Gói chứa nguyên request trong manifest và tham chiếu để tra cứu approval,
claim, attempt, worker session và isolation. Tại máy riêng, Owner đối chiếu
`claims.externalId`, `claims.subject` và `claims.sessionId` với identity
proof và principal binding đã xác thực. Owner dùng nguồn đọc DB/evidence
tin cậy để kiểm environment, policy digest, approval cho đúng plan digest,
scheduler claim theo `request.claimRequestId` và isolation theo queue,
credential, repository, worktree và lease. So sánh request độc lập với
manifest export bằng `canonicalDigest(request)`, và so sánh
`isolationDigest` với digest của `execution_bindings.body` đọc độc lập.
Dựng file `trusted-attempt-evidence.json` từ các giá trị đã đối chiếu và
deadline Owner chấp thuận, với cùng schema `claims`, `request`, `attemptId`,
`scope`, `environmentId`, `policyDigest` và `isolationDigest`.
Gói review chỉ là đầu vào đề nghị ký. **BLOCKED** nếu thiếu nguồn evidence
độc lập, worker hoặc session lệch, hoặc deadline đã qua.

Owner chạy từ release đã duyệt trên máy riêng. Dùng `issuer.pub` đã xác minh
độc lập với file chuyển từ runtime. Tool so sánh toàn bộ evidence, kiểm
request digest và TTL, rồi hiển thị claims cùng digest để Owner nhập xác
nhận. `issuer.key` Ed25519 mode 0600 chỉ lưu trên máy Owner.

```sh
G5_ATTEMPT_EVIDENCE="$OWNER_DIR/trusted-attempt-evidence.json" \
  node --import tsx tools/g5-owner-sign.ts attempt "$OWNER_DIR/issuer.key" "$OWNER_DIR/issuer.pub" \
  "$OWNER_DIR/attempt-review.json" "$OWNER_DIR/attempt-signed.json"
```

Owner trả `attempt-signed.json` qua kênh riêng đã xác minh. Operator đặt
file dưới UID `gogo-runtime`, mode 0600, ở thư mục bàn giao ngoài worktree.
Import dựng lại expected claims theo manifest và deadline đã export. CLI
dùng `g5_doctor` kiểm public key với DB pin theo environment trước khi kiểm
Ed25519 và ghi `issuer-response.json` nguyên tử. Retry cùng artifact trả lại
cùng đường dẫn. Artifact xung đột bị từ chối. `attest` đọc response của đúng
attempt, kiểm lại DB pin, chữ ký, worker session, request digest và deadline
rồi ghi `worker.json`. Replay kiểm lại pin và proof đã lưu. Thiếu pin hoặc
pin lệch trả `BLOCKED policy_unavailable`. Execution preload kiểm cùng pin
qua `g5_exec_app` trước khi resolve principal.

```sh
run_pilot attest-import --in "$G5_HANDOFF/attempt-signed.json"
ATTEST_JSON="$(run_pilot attest "$EXPIRES_AT")"
export G5_WORKER_PROOF="$(printf '%s' "$ATTEST_JSON" | jq -er '.proofFile')"
```

Chuẩn bị `policy.json` gồm `environmentId` và `rolePolicy` khớp release đã
provision. `pg.json` gồm `{"url":"postgresql://…"}` của app login chỉ thuộc
`v2_app`. Denial custody cung cấp journal root, witness và signing key của
recovery gate đang mở. Dùng file UID 502, mode 0600, dưới home riêng. Tất cả
state, token bundle, worker proof và journal nằm ngoài `~/work`. Ghim image theo Docker
image ID `sha256:…`. Codex egress sidecar đã khởi động từ image pin, tên
`${G5_EGRESS_PREFIX}-codex`. Xác nhận source và destination của Colima mount
chỉ chia sẻ cây `~/work`.

**Bước 80 BLOCKED** cho tới khi custodian cập nhật
`g5-pilot-80-execution.sh` ngoài repo theo release. Kit hiện export đường dẫn
PEM của GitHub App. Entry từ chối cấu hình PEM, kể cả khi có token bundle.

Owner mint trên máy riêng từ checkout release đã duyệt. Dùng RSA PEM của App
`5992876` và một Ed25519 key riêng để ký receipt G5. Hai private key uid của
Owner, mode `0600`, ở máy Owner. Tiếp tục dùng `g5-owner-sign.ts` cho proof,
inventory và approval.

GitHub mặc định cấp installation token stateless dạng `ghs_APPID_JWT`,
khoảng 520 ký tự và có dấu chấm. G5 xử lý token write và readback như chuỗi
opaque dài tối đa 4096 ký tự, có prefix `ghs_` và ít nhất một ký tự trong
`[A-Za-z0-9._-]` sau prefix. Token legacy hợp lệ theo cùng quy tắc.
[GitHub Changelog 2026-10-02](https://github.blog/changelog/2026-10-02-stateless-github-app-installation-tokens-rolled-out/).

```sh
umask 077
node --import tsx tools/g5-owner-mint-token.ts "$APP_RSA_KEY" "$RECEIPT_ED25519_KEY" "$NEW_TOKEN_BUNDLE"
```

CLI tra installation của sandbox, yêu cầu ID `187497840`, mint riêng cho repo
`1476144936` với `contents:write`, `pull_requests:write` và chấp nhận mặc định
`metadata:read`. Output là file mới `0600`, stdout chỉ có expiry. Custodian
ghim public key Ed25519 SPKI từ nguồn Owner đã xác minh qua kênh độc lập với
bundle. Bàn giao bundle riêng cho `gogo-exec` UID 502. Bundle và public key đều
phải là regular file `0600`, một hard link, path thật dưới home, ngoài `~/work`
và ngoài các đường dẫn state có thể ghi. Giữ token ngoài env, argv, log và
evidence.

Entry kiểm receipt ký đúng token, App, installation, repo, quyền và thời hạn.
Chính token phải trả đúng một repo trên `GET /installation/repositories`, khớp
ID và slug sandbox, không có trang kế tiếp. Tuổi thọ tối đa `1h`. Khi compose,
TTL còn lại phải ít nhất `deployment.timeoutMs + 120_000 ms`. Phần
`120_000 ms` dành cho publish/readback. Mỗi lần kết nối lại để publish hoặc
replay kiểm còn ít nhất `120_000 ms`. Đồng bộ đồng hồ Owner và host. Mint
bundle mới cùng binding nếu cần replay sau khi bundle cũ hết hạn.

Chạy các lệnh dưới đây trong shell `gogo-exec` dành cho G5. Điền các biến báo
thiếu bằng giá trị release. Lấy `APPROVED_G5_WORKLOAD_IMAGE` và
`APPROVED_G5_EGRESS_IMAGE` từ hồ sơ release đã duyệt để đối chiếu với cấu hình
runtime. Giữ nội dung secret ngoài argv.

Khi cài executor lần đầu, chạy một lần dưới `gogo-exec` từ checkout đã duyệt
để tạo state riêng và ghi bằng chứng `publish.sqlite` chưa từng được tạo.
Lệnh yêu cầu thư mục state mới hoàn toàn và trả lỗi nếu thư mục đã tồn tại.

```sh
umask 077
S="$HOME/.local/state/gogo/g5"
mkdir -p -m 700 "$(dirname "$S")"
node --import tsx --input-type=module -e \
  'import { provisionPublishState } from "./src/execution/internal/publish-ledger-lifecycle.ts"; provisionPublishState(process.argv[1]);' "$S"
```

Dùng state hiện hữu khi retry hoặc restart. Nếu state đã từng tồn tại nhưng
bị mất hoặc thiếu bản ghi vòng đời, dừng stopped handoff và chuyển Owner
đối soát. State cũ có thể tiếp tục xử lý các attempt thông thường. Để bật stopped handoff cho
các attempt mới, quiesce state cũ, giữ nguyên ledger và inventory để đối
soát, rồi provision state riêng mới sau khi Owner xác nhận cutover.

```sh
set -eu
umask 077
test "$(id -un):$(id -u):$HOME" = 'gogo-exec:502:/Users/gogo-exec'
test "$(pwd -P)" = "$(git rev-parse --show-toplevel)"
case "$(pwd -P)/" in "$HOME/work/"*) exit 1;; esac
unset DOCKER_HOST DOCKER_CONTEXT NODE_OPTIONS
C="$HOME/.config/gogo"
S="$HOME/.local/state/gogo/g5"
test -d "$S"
mkdir -p -m 700 "$S/inventory" "$S/artifacts" "$S/credentials" "$S/evidence"
export G5_DOCKER_BINARY="$(command -v docker)" G5_COLIMA_BINARY="$(command -v colima)"
export G5_DOCKER_SOCKET="unix://$HOME/.colima/g5/docker.sock"
export G5_GITHUB_APP_ID=5992876 G5_GITHUB_INSTALLATION_ID=187497840 G5_GITHUB_REPOSITORY_ID=1476144936
unset G5_GITHUB_PRIVATE_KEY_PATH
export G5_GITHUB_TOKEN_PATH="$C/g5-installation.json"
export G5_GITHUB_RECEIPT_PUBLIC_KEY="$C/g5-receipt.pub"
export G5_POLICY_PATH="$C/policy.json" G5_PG_CONFIG_PATH="$C/pg.json"
export G5_WORKER_PUBLIC_KEY="$C/worker.pub"
export G5_INVENTORY_ROOT="$S/inventory" G5_ARTIFACT_ROOT="$S/artifacts" G5_CREDENTIAL_STATE="$S/credentials"
export G5_LEDGER_PATH="$S/publish.sqlite" G5_SLOT_PATH="$S/slots.sqlite"
: "${G5_JOURNAL_ROOT:?denial custody journal directory}" "${G5_JOURNAL_WITNESS:?signed head path}" "${G5_JOURNAL_KEY:?journal key path}"
: "${G5_WORKLOAD_IMAGE:?approved workload image ID}" "${G5_EGRESS_IMAGE:?approved egress image ID}" "${G5_EGRESS_PREFIX:?egress name prefix}"
: "${G5_HOST_ID:?deployment host ID}" "${G5_CREDENTIAL_TENANT:?canonicalDigest(scope)}"
export G5_JOURNAL_ROOT G5_JOURNAL_WITNESS G5_JOURNAL_KEY G5_WORKLOAD_IMAGE G5_EGRESS_IMAGE G5_EGRESS_PREFIX
export G5_STOP_AUTHORITY_KEY="$C/stop-authority.key"
test "$(stat -f '%u:%Lp:%z' "$G5_STOP_AUTHORITY_KEY")" = 502:600:32
export G5_HOST_ID G5_CREDENTIAL_TENANT
export G5_CREDENTIAL_REF=g5-sandbox-app
test "$(stat -f '%u:%Lp:%l' "$G5_GITHUB_TOKEN_PATH")" = 502:600:1
test "$(stat -f '%u:%Lp:%l' "$G5_GITHUB_RECEIPT_PUBLIC_KEY")" = 502:600:1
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
Token bundle và Docker socket chỉ ở host. Nếu guest probe thiếu sudo, sai boot/daemon
hoặc thiếu tầm nhìn `/proc`, entry phải deny hoặc giữ quarantine nếu lỗi xảy ra sau launch.

Sau launch và readback/replay, thu hồi token qua GitHub hoặc chờ đến expiry.
Dọn các bản bundle trên máy Owner, kênh bàn giao và host. Chỉ giữ expiry và
evidence publish đã kiểm tra redaction.

## 4. Đối chiếu claim và admission

Chạy `await-claim` ở bước 2 trước khi xuất manifest ở bước 3. CLI dùng worker
context đã xác thực (`channel: 'worker'`, role `service`) qua
[scheduler của deployment](../src/scheduler/claim.ts). Gọi
`Scheduler.claim(context, { queues: [{ path, planDigest, scopeEpoch }] }, requestId)`
với `path` của plan đã duyệt sau khi Goal vào `executing` và admission mở. CLI
giữ nguyên `requestId` khi retry cùng lượt claim.

Đối chiếu claim với request đã duyệt trong `$REQ`. Kiểm đủ `path` của task
(`scope`, `goalId`, `planId`, `taskId`), `planDigest`, `scopeEpoch` và `approvalId`.
Kiểm `requestId` trong claim khớp `claimRequestId` trong `$REQ` và ID đã lưu.
`export` kiểm lại `Scheduler.admit(context, claim)` và chỉ thành công khi trả `true`.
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

`receipt` đối chiếu inventory và publish ledger với một execution, một
delivery đã xác nhận và một lease released qua tenant RLS. Sau stop và replay,
bàn giao snapshot inventory và SQLite ledger cho `gogo-runtime` theo
[checklist §4](g5-mac-mini-checklist.md#4-một-lượt-pilot-dương-tính).
Dùng đường dẫn snapshot trong `dispatch.attempt`, tách khỏi state của preload.

### Gắn probe ghi worktree vào pilot prep

Chạy installer trên bản staging của kit host trước khi chạy
`g5-run-pilot-prep.sh`. Installer thêm lệnh
`workspace-write` vào `g5-prep-host.sh` và gọi lệnh đó sau canary, kể cả khi
canary dùng cache. Kit installer đưa helper lên host và đối chiếu checksum
cùng những file prep khác.

```sh
node --import tsx deploy/g5/host/g5-stage-prep-worktree-write.ts "$G5_KIT_STAGING"
```

Stage kit và pin workload image từ cùng release. Script stage dùng pin
`G5_COLIMA_WORKTREE_OWNER` của builder. Probe chưa stage sẽ từ chối chạy.
Colima trình bày worktree `0700` với owner `502:1000` trong guest. Builder
và probe dùng identity của owner để ghi theo mode hiện có, với root filesystem
read-only, không capabilities và chỉ bind RW worktree riêng. Host giữ ACL
và mode. Probe tạo marker với umask `077`, dùng nonce thay cho credential thật
trên mount read-only.
Đọc `workspace-write.txt` trong log prep. Receipt ghi release SHA, daemon ID,
workload image digest, UID/GID và kết quả `cmp` sau khi cả `gogo-runtime`
và `gogo-exec` đọc đúng bytes từ host và probe xác minh cleanup.
Để qualify trên Colima, kiểm qua prep với bind chỉ host user ghi được.
Prep phải fail và dọn probe. Chạy lại qua prep với mount hợp lệ và kiểm
receipt trước khi mở pilot gate.

### Bàn giao stopped claim sau denial

Khi attempt trả `blocked/execution_failed`, `blocked/publish_diff_denied` hoặc
`denied/workspace_path_denied`, dừng launch và chờ mọi inventory writer và
ledger writer thoát. Giữ trạng thái quiesce đến khi hoàn tất bàn giao và
Owner release. Chạy dưới `gogo-exec` với manifest và request nhận trong bước
handover. Với hai denial trước publish, snapshot chỉ chấp nhận state riêng
mode 0700 có bản ghi vòng đời hợp lệ và khớp identity đã lưu trong inventory
trước khi launch attempt. Inventory cũ thiếu identity này không cấp được
publication proof. Ledger có thể vắng nếu bản ghi còn
xác nhận chưa từng tạo. Khi ledger đã tạo, snapshot đọc ledger gốc mode
0600 theo đúng publication key.

Dừng ở `BLOCKED release_stopped_publication` khi custody thiếu hoặc mơ hồ,
gồm state cũ, ledger bị xóa, di chuyển hoặc thay thế, symlink, sai owner hay
mode, có dấu hiệu chuẩn bị publish hoặc conflict, hoặc writer gián đoạn
trong lúc mở ledger lần đầu. Giữ claim và chuyển Owner đối soát state gốc.
Giữ nguyên bản ghi vòng đời và lock còn sót để điều tra.

```sh
node --import tsx tools/g5-stopped-snapshot.ts \
  "${G5_STOPPED_MANIFEST_DIRECTORY:?thư mục handover đã nhận}" "$G5_INVENTORY_ROOT" "$G5_ARTIFACT_ROOT" "$G5_LEDGER_PATH"
```

Lệnh in `directory`, `requestDigest`, `evidenceDigest` và, với hai denial trước
publish, `publicationProofDigest`. Đọc diagnostic đã lọc từ denial artifact nếu
có. Admin đọc các file trong `inventory/` và `artifacts/` bằng tài khoản nguồn,
gồm `artifacts/pre-publish.json` khi có publication proof. Tạo thư mục đích
mới cho `gogo-runtime` và ghi file bằng tài khoản nhận, giữ nguyên tên file,
thư mục con, mode 0700 cho thư mục và 0600 cho file. Đặt
`dispatch.attempt.inventoryRoot` thành thư mục `inventory/` đích và
`dispatch.attempt.artifactRoot` nếu có thành thư mục `artifacts/` cùng cấp.
Đối chiếu các digest với claim trước khi Owner ký `release-stopped-claim`.
Với hai denial trước publish, thêm `publicationProofDigest` vào claims ký.
Retry cùng proof sau khi release commit đọc lại receipt trong PostgreSQL.

`close-unadmitted-goal` cần control worker của deployment đang chạy, với
authority cho các Goal dùng chung control queue. Lệnh close gửi cancel,
finish và chờ workflow projection. Nếu worker gián đoạn, khôi phục worker
rồi chạy lại cùng proof.

### Đối soát publish

`reconcile` đọc thêm ref, PR theo head/base, sole parent, danh sách file thay
đổi và nội dung `g5-proof.txt` tại prepared SHA trên đúng GitHub installation
và repository. Adapter dùng
[`sandboxGitHubReadback`](../src/execution/internal/github-publish.ts).
Với production dispatch preload, đặt `G5_GITHUB_READ_TOKEN_FILE` tới installation token bundle do Owner mint
off-host, trong thư mục riêng dưới tenant root và ngoài worktree, mode
0400 hoặc 0600, UID `gogo-runtime`. Receipt cùng định dạng #326
`{token, receipt:{claims,signature}}`, với `contents: read` và
`pull_requests: read`, đúng App `5992876`, installation `187497840` và
repo `1476144936`. Chữ ký receipt dùng Owner key đã pin trong PostgreSQL.
Adapter kiểm thời hạn, quyền, scope và token digest trước khi đọc GitHub.
Khi #326 chỉ cấp bundle có quyền publish hoặc thiếu bundle chỉ đọc,
`reconcile` trả `BLOCKED remote_readback_token`.

Với deployment dùng các port cấu hình trực tiếp, Owner có thể mint token
readback trên máy riêng bằng App RSA PEM của sandbox.
PEM của GitHub App luôn ở máy Owner.

```sh
umask 077
node --import tsx tools/g5-owner-mint-token.ts --read-only "$APP_RSA_KEY" "$NEW_READBACK_TOKEN"
```

CLI chỉ yêu cầu quyền `contents:read` và `pull_requests:read` cho sandbox.
Output là file mới mode `0600` chứa token thô, stdout chỉ có expiry.
Cả hai chế độ mint dùng giờ GitHub từ response khi đồng hồ Owner chậm tối đa
60 giây và vẫn kiểm tuổi thọ tối đa một giờ.
Bàn giao file qua kênh secret cho `gogo-runtime`. Đặt file thuộc
`gogo-runtime`, mode `0600`, trong thư mục riêng ngoài worktree và vùng share
vào VM, ví dụ `/Users/gogo-runtime/g5/inputs/github-readback.token`.
Khi dùng route runtime readback của #319, đặt `githubReadbackTokenFile` trong
`pilot.json` trỏ đến đường dẫn tuyệt đối đó. Cấp token mới khi token hết hạn.

CLI trên host chỉ dùng `https://api.github.com` cho readback.

Với attempt đã publish trước migration 0056, dùng `requestId` từ receipt
`await-claim` gốc hoặc `request_id` của claim tương ứng trong PostgreSQL.
Gán ID đó cho `CLAIM_REQUEST_ID` khi gọi `receipt` và `reconcile`.

```sh
run_pilot receipt >"$E/local-receipt.json"
run_pilot reconcile >"$E/reconciled.json"
jq -e --arg sha "$SHA" '.stop == "verified_stopped" and .hostProcesses == 0 and .preparedSha == $sha' "$E/reconciled.json"
```

Sau publish thật, lease có thể đã `released` trong khi claim vẫn ở `leased`.
Trên checkout 0059, completion dùng quy trình sau.

Từ migration 0059, `reconcile` cho request v2 cần DSN `control` của
`gogo-runtime`. Sau khi remote readback khớp, CLI dùng login `g5_control`,
đặt effective role `v2_app` và gọi `v2.complete_claim` trong worker session.
Lần ghi đầu kiểm tra Goal còn cho phép dispatch và approval grant còn hiệu lực
theo policy version dùng lúc cấp lease. Writer ghi digest của published receipt
và remote readback cùng với trạng thái `succeeded` của execution và claim trong một transaction.

Từ migration 0060, `reconcile` cho request v2 cần DSN `control` của
`gogo-runtime`. Sau khi remote readback khớp, CLI dùng login `g5_control`,
đặt effective role `v2_app` và gọi `v2.attest_g5_readback`. Hàm này kiểm
`session_user` và gọi `v2.complete_claim` trong worker session.
Lần ghi đầu kiểm tra Goal còn cho phép dispatch và approval grant còn hiệu lực
theo policy version dùng lúc cấp lease. Writer ghi attestation bất biến gồm
proof version, environment, scope, claim request ID và digest, attempt, action,
confirmed receipt digest và digest của GitHub readback. Attestation được lưu
cùng với trạng thái `succeeded` của execution và claim trong một transaction.

Execution đi từ `running` qua `verifying` đến `succeeded` với exit receipt
trỏ tới published receipt.
Nếu mất response, chạy lại `reconcile` với cùng request. Khi proof khớp bản đã
lưu, writer trả thành công mà không ghi thêm, kể cả khi Goal đã tạm dừng hoặc
grant đã hết hạn hay bị thu hồi. Với manifest v1, CLI chỉ trả readback.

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

### Resume claim bị từ chối trước #503

Chỉ dùng `resume-claim --legacy-proof` khi có chứng từ triển khai gốc lúc claim
của predecessor trên `ff4a29b52622e20a7dbb7e8d9e02270abd495824`. Operator giữ
nguyên bytes JSON của chứng từ trong `custody.directory/legacy-deployment-<full-attempt-id>.json`
với mode `0600`. Chứng từ phải chứa `releaseSha`, `environmentId`, `policyDigest`,
`attemptId` và `requestDigest`. Pin SHA-256 của bytes gốc vào `legacyDeploymentReceiptDigest`
trong config Control đã xác minh độc lập. Owner ký `deploymentDigest` bằng cùng digest.
Nếu mất chứng từ gốc hoặc pin độc lập, giữ claim ở `reconcile_required`.

Trước khi gọi `resume-claim --legacy-proof`, dưới UID `gogo-runtime`, lưu
SHA-256 của file truyền qua `--legacy-proof` làm `PROOF_SHA256`. Sau khi lệnh
trả `status: resumed` và `admitted: true`,
Control đọc `v2.g5_publish_absences.observation_digest` theo đúng scope, Goal,
plan, task và predecessor request ID của succession đã admit. Dùng giá trị đó
làm `OBSERVATION`. Dưới UID `gogo-runtime`, lấy file Control đã persist tại
`dirname(dispatch.attempt.ledgerPath)/.legacy-publish-absence-<OBSERVATION>.json`
trong `receipt-<RUN>`. Đối chiếu kết quả `shasum -a 256 "$CONTROL_PROOF_FILE"`
với `PROOF_SHA256` đã lưu. Chuyển digest và observation qua handoff đã xác
minh. Chuyển nguyên bytes sang file handoff riêng mode 0600 mà `gogo-exec` đọc
được.

Trước khi chạy successor, vào checkout đã duyệt dưới `gogo-exec` (UID 502),
đặt `G5_LEDGER_PATH` tới `publish.sqlite` trong executor state dir ở mục 5,
rồi chạy:

```sh
npm run execution:start -- install-legacy-proof "$OBSERVATION" "$PROOF_SHA256" < "$LEGACY_PROOF_HANDOFF"
```

Verb đọc bytes từ stdin, kiểm chữ ký và digest, rồi tạo file
`dirname(G5_LEDGER_PATH)/.legacy-publish-absence-<OBSERVATION>.json` mode 0600
dưới UID executor. Lệnh chỉ trả `installed` sau khi đối chiếu bytes tại đích.
Chạy lại với cùng bytes được phép. File đích khác bytes cần operator điều tra
trước khi chạy successor. Khi publish, executor đối chiếu bytes với observation
trong PostgreSQL. Control giữ bản đã persist để đối chiếu snapshot gốc.

### Nâng cấp 0055 → 0056

Operator dừng nhận claim mới trước cutover. **Hoãn 0056 khi còn attempt dở.**
Trên 0055, hoàn tất publish hoặc xác minh stop, release lease và reconcile
effect theo bước 5–6. Lưu receipt kết thúc cho Owner đối chiếu trước khi nâng.
Giữ nguyên manifest, request và worker proof đã ký. `ExecutionRequest` v2
yêu cầu `claimRequestId` để bind đúng lượt claim tại lease gate. Đổi version
giúp nhận diện rõ request cũ. Đường đọc receipt/reconcile vẫn đọc manifest
v1, còn replay execution của attempt v1 phải hoàn tất trên 0055.

Với claim legacy chưa tới lease, operator dừng caller cũ, xác minh binding
đó chưa tạo lease và chưa phát sinh effect, rồi lưu readback cùng scope,
Goal, plan ID, task, digest, epoch, approval và claim ID trong receipt riêng.
Owner xác nhận đóng lượt pilot cũ, chạy `revoke` theo bước 2 và đối chiếu
hai receipt thu hồi builder grant với denial ledger. Sau 0056, dùng
`dispatch.runId` mới và chạy lại `prepare`, `review`, `approve` để có
Goal, plan và approval mới. Operator dùng digest và epoch của lượt mới,
tạo claim ID mới và lưu receipt `await-claim` cùng approval receipt. Dòng
legacy `expires_at IS NULL` được giữ để audit và fence plan cũ. Nếu thiếu
quyền hoặc receipt, giữ lượt chạy ở trạng thái **BLOCKED**.

### Nâng cấp 0056 → 0057

Operator dừng nhận claim và launch mới trước cutover. Trên 0056, hoàn tất và
reconcile mọi attempt đã launch theo bước 5–6. Đối chiếu inventory, lease và
evidence của từng attempt; xác nhận lease đã `released` và kết quả publish
hoặc stop đã được ghi nhận trước khi nâng.

**BLOCKED** nếu còn bất kỳ lease `held` từ 0056 hoặc attempt đã launch chưa
reconcile xong. Giữ nguyên 0056 để xử lý và đối chiếu lại trước khi áp dụng
0057, kể cả khi migration được chạy qua `commission`.

Trên 0058, nếu approval được chèn qua đường import/provision với ngữ cảnh thiếu quyền `command`, trigger bỏ qua bước ghi `superseded` cho claim của plan tổ tiên. Lease gate vẫn chặn claim cũ, kể cả khi readback còn hiển thị `active`.

### Nâng cấp 0058 → 0059

Chạy lại `commission` theo mục 7 để áp dụng migration và cấp cho `g5_doctor`
quyền `SELECT` trên các cột `ordinal`, `name` và `digest` của
`public.v2_migration_history`. Nếu chỉ áp dụng migration mà chưa cấp quyền,
`doctor` trả **BLOCKED** ở bước `migration`. Chạy `doctor` sau khi
`commission` thành công và xác nhận **READY** trước khi tiếp tục pilot.

### Gia hạn quyền sau ordered admission (LC-T4)

Chạy các lệnh host từ release đã duyệt, với migration 0068 và config gốc của
pilot. Kiểm tra Goal đang `executing`, admission đã mở và projection đã bắt
kịp. Nếu Goal đang fenced chờ admission và CLI trả `renewal_admission`,
chuyển sang scoped reapproval trên cùng Goal.

Với Goal legacy chưa có `request_bindings` và `request_revisions`, chạy bước
prepare chỉ ghi binding cho Goal và plan đã có. Kiểm receipt trả về giữ nguyên
`goalId`, `logicalRunId`, `planDigest` và create receipt.

```sh
./deploy/g5/host/g5-pilot.sh prepare "$CONFIG" --bind-legacy
```

Nếu `prepare --bind-legacy` trả `BLOCKED bind_legacy_goal_create` do cả
ba caller grant hết hạn, lưu decision ID rồi chạy `reissue-caller-grants`
trước khi bind. Owner ký proof với ba ref đúng Goal và epoch:
`goal.create/planning`, `goal.control.owner/execution`, `goal.read/owner-review`.
Dùng nonce mới và TTL tối đa 15 phút. Lần đầu, lấy cả ba ref từ plan FROM.
Nếu RUN đã cài custody TO từ receipt hai grant, lấy `goal.create` gốc cùng
hai successor `control/read` trong receipt cũ. Điền `priorReceiptDigest` bằng
SHA-256 của canonical JSON toàn bộ receipt cũ. Cả ba predecessor phải đã hết
hạn tự nhiên. Proof hai grant cũ vẫn dùng được để đọc lại receipt đã commit.

Với RUN giữ nguyên deployment, lưu decision ID nếu `renew` hoặc
`resume-checkpoint` trả `grant_invalid_or_expired`. Áp dụng migration 0095
rồi dùng claims có
`mode: "same-deployment"` và `sourceCustodyDigest` bằng digest đầy đủ của
custody nguồn đã được Owner duyệt độc lập. Bỏ trường `transitionReceiptId`.
Trên runtime host, nạp `G5_APPROVED_CUSTODY_PLAN` và
`G5_APPROVED_CUSTODY_DIGEST` từ pin nguồn đã duyệt trước khi gửi proof.
Nếu thiếu pin độc lập, dừng tại B5. Cả ba grant body phải khớp PostgreSQL,
approval và cả ba expiry phải có trước hoặc bằng `issuedAt` đã ký, và DB
phải xác nhận environment chưa từng có transition receipt. Điều này vẫn áp
dụng nếu deployment từng rời policy hiện tại rồi quay lại. Ký đủ environment,
policy, Owner subject/epoch, plan path, RUN và logical RUN, workflow lineage,
generation, plan digest, approval ID, ba predecessor ref, nonce và cửa sổ
`issuedAt`–`expiresAt` tối đa 15 phút.

Khi cấp tiếp từ ba successor, dùng plan TO đã pin làm custody nguồn, chờ cả
ba grant hết hạn, rồi cung cấp `priorReceiptDigest` và file receipt trước.
Dùng proof đã gửi và custody nguồn tương ứng khi đọc lại receipt qua replay.
Successor của một receipt không bao giờ được dùng như grant gốc, ở cả hai
mode. Proof thiếu `priorReceiptDigest` bị chặn với
`caller_reissue_prior_receipt`, kể cả sau khi deployment đã chuyển policy.
Sau install, kiểm `resume-checkpoint` trên cùng RUN. Root renewal vẫn cần
proof `renew` riêng. Trạng thái pre-publish denial vẫn cần bằng chứng
successor riêng của D1 trước khi resume live.

Owner ký draft bằng `g5-owner-sign.ts reissue-caller-grants`. Trên runtime
host, ghi receipt mới vào file riêng tư, rồi dùng plan nguồn đã pin để
tạo proposal. Khi nối tiếp receipt hai grant, `SOURCE_PLAN` là file TO đang
dùng, `SOURCE_DIGEST` là digest đã pin của file đó và `PRIOR_RECEIPT` là
file receipt hai grant. Lần đầu bỏ đối số `PRIOR_RECEIPT`.

```sh
umask 077
./deploy/g5/host/g5-pilot.sh reissue-caller-grants "$CONFIG" "$GOAL_ID" "$SIGNED_PROOF" > "$RECEIPT"
./deploy/g5/host/g5-custody-to.sh propose "$CONFIG" "$SOURCE_PLAN" "$SOURCE_DIGEST" "$RECEIPT" \
  ${PRIOR_RECEIPT:+"$PRIOR_RECEIPT"} > "$PROPOSAL"
```

Owner chạy `g5-custody-to.sh review "$PROPOSAL"`, kiểm đủ ba grant body rồi nhập
toàn bộ digest 64 ký tự hex. Trên runtime host, cài proposal đã duyệt:

```sh
./deploy/g5/host/g5-custody-to.sh install "$CONFIG" "$SOURCE_PLAN" "$SOURCE_DIGEST" "$RECEIPT" \
  "$APPROVED_PROPOSAL_DIGEST" ${PRIOR_RECEIPT:+"$PRIOR_RECEIPT"}
```

File mới `plan-to-<proposalDigest>.json` có mode `0600`. Giữ file nguồn.
Nạp hai export `G5_APPROVED_CUSTODY_PLAN` và `G5_APPROVED_CUSTODY_DIGEST`
từ kết quả cài đặt vào môi trường cho process CLI mới. Chạy lại
`prepare --bind-legacy` trên cùng RUN và đối chiếu create receipt.

Xuất đủ ba bộ claims trước khi chạy `renew` lần đầu nếu cả ba root đã hết hạn. Dùng kind
`approval`, `agent` hoặc `repository`, cùng successor ID, command ID và nonce
riêng cho từng proof. Chọn TTL đủ cho handoff và các thao tác còn lại, tối đa
86.400 giây tính từ giờ PostgreSQL lúc xuất.

```sh
umask 077
./deploy/g5/host/g5-pilot.sh renew-export "$CONFIG" "$GOAL_ID" "$GRANT_KIND" \
  "$SUCCESSOR_ID" "$COMMAND_ID" "$NONCE" 1200 > "$DRAFT"
```

Chuyển file draft qua kênh custody đến máy Owner. Owner kiểm binding và cửa sổ
thời gian trong `claims`, rồi ký nguyên file draft bằng `g5-owner-sign.ts renew`
với key đã pin cho environment. Signer giữ các kiểm tra custody của private key,
tự dựng lại bytes từ `claims` và từ chối với `renewal_draft_bytes` khi chúng
khác `signingBytesBase64` trong draft. Không ký tay bytes bằng công cụ khác.
Dùng `OWNER_KEY_FILE` như khi ký approval, và đặt `OWNER_PUBLIC_KEY_FILE` thành
public key PEM của Owner đã pin cho environment.

```sh
node --import tsx tools/g5-owner-sign.ts renew "$OWNER_KEY_FILE" "$OWNER_PUBLIC_KEY_FILE" \
  "$DRAFT" "$SIGNED_PROOF"
```

File kết quả gồm `claims` nguyên vẹn và `signature`, mode `0600`. Chuyển về
host và nộp trước khi hết TTL.

```sh
./deploy/g5/host/g5-pilot.sh renew "$CONFIG" "$GOAL_ID" "$SIGNED_PROOF"
```

`renew` không cần mở planning gate. Lệnh chỉ đối chiếu lại các input đã ghim
của quyết định đã commit và không khởi động planner hay critic, nên giữ gate
`closed` khi gia hạn. `prepare`, critic và publish vẫn kiểm tra gate như cũ.
Nếu deployment thiếu renewal resolver, `renew` trả
`BLOCKED renewal_authority_unavailable` và không dùng resolver của planning.

Trước khi kích hoạt một release mới trên host, chạy `renew-probe <config> <goalId>`
bằng chính release, config, preload và login sẽ chạy `renew` (#584). Lệnh chỉ đọc:
mọi transaction (resolve principal, kiểm membership, probe) mở bằng
`REPEATABLE READ READ ONLY` ngay từ `BEGIN`, không gọi `lock_open_gate` (không
`FOR SHARE`), không khoá Goal, không ghi receipt, không gọi Temporal, planner, critic
hay provider. Recovery gate được kiểm không khoá bằng `v2.binding('command')`
trong chính snapshot đó, nên một phiên khác đang giữ dòng gate không làm lệnh phải
chờ. Lệnh đọc Goal head, quyết định, tip của ba renewal và request revision trong
một snapshot, xuất snapshot đó (`pg_export_snapshot`) cho renewal resolver của
`renew` chạy bằng login Owner (`SET TRANSACTION SNAPSHOT`), để tính lại ba digest
(`effectiveConfigDigest`, `grantSnapshotDigest`, `budgetPolicyDigest`) tại cùng thời
điểm và so với plan đã commit. Planning gate được đọc trước và sau snapshot bằng
reader của planning service (cùng file, forbidden roots và kiểm custody); mỗi lần
đọc ghi `closed` và `identity` (digest của device, inode, link, size, mtime, ctime và
nội dung file). Kết quả là JSON canonical (key đã sắp xếp) gồm
`digests.pinned`/`digests.resolved`, `stale`, `gateClosed`, `gate.before`/`gate.after`,
`scopeEpoch`, `approvalId`, `planDigest`, `allowedActionsDigest`, `budgetLimitRef`,
tip của ba renewal, `release`, `status` và `reasons`. Digest lệch
(`stale_plan_binding:<digest>`), gate không đọc được là `closed` cả hai lần
(`planning_gate_not_closed`) hoặc identity khác nhau giữa hai lần đọc
(`planning_gate_changed`) cho `status: denied` và exit 1; thiếu resolver, thiếu gate
reader, recovery gate đóng hoặc Goal không ở trạng thái renew được thì
`BLOCKED <lý do>` và exit 1. B5, ledger và
kill switch vẫn do kit kiểm riêng.

Resume sau gia hạn (#587): checkpoint CP2 đã ghi trước khi grant hết hạn vẫn
resume được sau khi gia hạn lại cả ba grant. **Không chạy lại
`resume-checkpoint`**: checkpoint mới hơn làm tuple CP2 không còn resume được.
Gọi `resume-claim` với đúng tuple CP2 (checkpoint digest, generation) và một
command ID cố định cho lượt resume. Mất ACK hoặc restart thì gọi lại với **đúng
command ID đó** để nhận lại receipt đã commit; command ID khác trả
`BLOCKED command_id_conflict` và không claim. Mỗi predecessor vẫn chỉ có tối đa
một succession (ràng buộc của migration 0069 không đổi); điểm mới là replay thành
công phải dùng đúng command ID của succession đó. Áp dụng cho cả `--legacy-proof`:
verifier #544 kiểm CP2 bằng cùng phép chứng minh renewal, trong lúc writer absence
đang giữ khoá dòng Goal. Product chỉ chấp nhận Goal head
đã đổi khi chứng minh được mọi bước từ cutoff tới head là renewal của cùng scope,
Goal, logical RUN, generation, plan, approval và request revision, nằm trên chuỗi
predecessor→successor của root renewal; nếu thiếu bằng chứng thì
`stale_checkpoint`.

Trước `resume-claim`, kit gọi `resume-probe` với cùng đối số
(`resume-probe <config> <goalId> <planDigest> <scopeEpoch> <predecessorRequestId>
<checkpointDigest> <expectedGeneration> <commandId>`). Lệnh chỉ đọc bằng login
worker, trong snapshot `REPEATABLE READ READ ONLY`, gate kiểm không khoá bằng
`v2.binding('dispatch')`, không khoá turn hay Goal, không ghi, không gọi Temporal
hay model. Stdout là một dòng JSON canonical:
`probe: "resume-classification"`, `goalId`, `planId`, `taskId`, `planDigest`,
`scopeEpoch`, `predecessorRequestId`, `checkpointDigest`, `expectedGeneration`,
`commandId`, `status`, `reasons`, `checkpoint` (`exact` | `renewed` | `null`),
`renewalSteps`, `successor` (`{requestId, commandId, leaseEpoch?}` | `null`),
`renewals` (`[{kind, root, tip, expiresAt, live}]`), `observedAt`, `release`.
`status`:
- `committed`: đã có receipt khớp đủ tuple và command ID; gọi lại `resume-claim`
  để nhận receipt đó.
- `needs_renew`: CP2 vẫn chứng minh được nhưng còn tip hết hạn
  (`renewal_expired:<kind>`); gia hạn các kind đó rồi probe lại.
- `ready`: CP2 chứng minh được và cả ba tip còn hạn; được gọi `resume-claim`.
  `ready` không thay kiểm tra trong `resume-claim`.
- `drift` (exit 1): không resume tuple này. Lý do: `predecessor_claim` (thiếu
  predecessor hoặc predecessor thuộc Goal khác với `<goalId>` của lệnh),
  `terminal`, `goal_head_binding`, `receipt_binding` (receipt khác command ID hoặc
  tuple), `recovery_generation`, `plan_binding`, `checkpoint` (head không chứng minh
  được là CP2 cộng renewal), `renewal_chain:<kind>` (chuỗi bị thu hồi hoặc gãy).
Lỗi xác thực, recovery gate đóng hoặc Goal không đọc được trả `BLOCKED <lý do>`
và exit 1.

Lưu receipt theo từng command ID. Khi `renew` thành công, projection đã xử lý
event và có thể chạy ngay `renew` cho grant kế tiếp. Nếu nhận
`BLOCKED renewal_projection_pending`, chạy lại `renew` với đúng file proof đã
ký để nhận receipt đã ghi sau khi projection bắt kịp. Khi đã gia hạn mọi grant
hết hạn, tiếp tục `await-claim`, `export` và `reconcile` theo request ID và plan
digest đã duyệt.

Renewal gắn với recovery generation lúc ký. Nếu sau renewal Goal gặp một
recovery incident (worker hoặc host dừng, fence, readback), generation tăng,
admission đóng và mọi successor đã cấp ngừng có hiệu lực cho Goal này. Lúc đó
`renew-export` và `renew` trả `renewal_admission` hoặc `renewal_binding`, và
nhánh A kết thúc: chuyển sang scoped reapproval trên cùng Goal. Không cấp lại
grant bằng đường khác.

Khi đóng lượt pilot, `revoke` thu hồi hai builder grant gốc cùng mọi successor
đã gia hạn từ chúng. Đối chiếu danh sách `revoked` với hai ref gốc và từng
`successorGrantRef` của các proof builder đã nộp. Successor của Owner approval
chỉ dùng được cho đúng plan đã duyệt và hết hạn theo TTL đã ký.

### Nâng cấp 0059 → 0060

1. Tạm dừng scheduler, execution caller và pilot đang dùng checkout 0059.
   Tạo snapshot PostgreSQL và lưu migration history. Triển khai checkout
   đã duyệt, chạy `commission` theo mục 7 rồi chạy `doctor` để xác nhận
   **READY** và migration cuối là `0060_g5_readback_authority.sql`. Khi nâng
   từ bản restore 0059 có history đã pin, dùng release `recovery/060` và
   thực hiện quy trình recovery gate và reconcile workflow của Goal trước
   khi mở lại admission.
2. Chạy pilot và preload đã duyệt dưới OS account `gogo-runtime`. Đặt mode
   `0400` hoặc `0600` cho file control DSN và bắt buộc mode `0600` cho file
   `githubReadbackTokenFile` nếu dùng các port cấu hình trực tiếp. Với
   production dispatch preload, cấp bundle theo mục 5. Đặt các file secret
   bên ngoài worktree, thư mục share vào VM và artifact do worker tạo. Kiểm tra
   owner, quyền thư mục cha, ACL và mount từ tài khoản `gogo-exec` và môi
   trường candidate. Hai môi trường này phải bị từ chối đọc hai secret và
   bị từ chối sửa config, checkout, preload và các thư mục chứa chúng. Chạy
   CLI bằng đường dẫn tin cậy và môi trường Node do operator kiểm soát.
3. Claim `succeeded` từ 0059 được giữ để kiểm toán. Scheduler và lease gate
   giữ task phụ thuộc bị chặn cho tới khi có attestation khớp. Để xác nhận
   claim cũ, giữ nguyên request v2, manifest và inventory/ledger gốc. Chạy
   `receipt` rồi `reconcile` với request ID gốc và token chỉ đọc trên route
   được duyệt. `reconcile` đối chiếu GitHub hiện tại và confirmed receipt mới
   nhất với bản completed đã lưu. Nếu evidence thiếu hoặc lệch, giữ task phụ
   thuộc bị chặn. Không tạo attestation từ digest đã lưu.
4. Đọc lại từ connection độc lập. Xác nhận claim và execution của A cùng
   `succeeded`, attestation khớp confirmed receipt và B chỉ có lease sau khi
   reconcile commit. Lưu revision, chứng cứ đã che secret và kết quả `doctor`.
   Nếu upgrade hoặc recovery lỗi, giữ dispatch dừng và khôi phục trên checkout
   0060 sau khi xác định nguyên nhân. Snapshot 0059 phải qua 0060 trước khi
   cho phép dispatch để áp dụng cùng kiểm tra dependency.

### Đóng Goal trước planning khi grant gốc đã hết hạn

Kit `close-preplan` xuất claims chứa `fromPolicyDigest` và `expiresAt` để Owner
ký trên máy giữ private key. Khi cần cấp grant thay thế, CLI kiểm chữ ký bằng
Owner key đã pin rồi dùng DSN `database.provision` để lấy attestation.
Transaction dùng `g5_control` kiểm attestation trước khi ghi grant và `cancel`.
Grant được cấp tối đa 5 phút và hết hạn chậm nhất tại `expiresAt` của proof.

## 6. Reconcile lease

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

## 7. Commission G5 runtime trên Mac mini

Owner duyệt host, profile, release, identity, quyền custody và cửa sổ thực thi. Dùng PostgreSQL 17 dành riêng cho deployment, có extension `vector` và ba database. Database runtime bắt đầu trắng. Hai database `temporal_persistence` và `temporal_visibility` có login cùng tên với database tương ứng. Cấp quyền sở hữu từng database cho login tương ứng và thu hồi `CONNECT`, `TEMPORARY` của `PUBLIC` trên hai database Temporal.

### Cấu hình operator

Chạy `commission` và `doctor` từ checkout đã duyệt bằng tài khoản hệ thống `gogo-runtime`. Tài khoản này sở hữu config, secret và public-key file, mode `0600` hoặc `0400`. Dùng đường dẫn tuyệt đối. Đặt thư mục denial journal, witness và HMAC key ngoài `~/work` của `gogo-runtime` và `/Users/gogo-exec/work` chia sẻ vào VM G5, bao gồm cả đích khi phân giải symlink. Giữ custody ngoài PGDATA, Temporal data và backup set dùng để restore database. Chuẩn bị thư mục custody trống mode `0700`, file key nhị phân ít nhất 32 byte và một đường dẫn witness chưa tồn tại trong thư mục riêng được bảo vệ. Giữ bản sao custody độc lập. Journal và witness do `commission` tạo.

Sinh sáu artifact offline theo [checklist §1](g5-mac-mini-checklist.md#1-owner-bàn-giao-cho-gogo-runtime).
Dùng cùng một bộ cho commission, doctor và pilot.

**RolePolicy — ĐỀ XUẤT — chờ Owner duyệt**

Principal `g5-owner` dùng `cli` với role `owner`. Principal `g5-worker`
dùng `worker` với role `service`.

| Operation | Channel / role | Resource kind | Purpose | Callsite |
| --- | --- | --- | --- | --- |
| `goal.create` | `cli` / `owner` | `goal` | `planning` | [prepare tạo Goal](../tools/g5-pilot-dispatch.ts#L422) |
| `goal.read` | `cli` / `owner` | `goal` | `owner-review` | [OwnerReview đọc card](../src/planning/review-ingress.ts#L90) |
| `goal.control.owner` | `cli` / `owner` | `goal` | `execution` | [cancel-attempt kiểm grant control](../tools/g5-pilot-attempt.ts#L259) |
| `plan.publish` | `worker` / `service` | `plan` | `planning` | [prepare publish plan](../tools/g5-pilot-dispatch.ts#L440) |
| `plan.admit` | `worker` / `service` | `approval` | `execution` | [prepare kiểm điều kiện ordered admission](../tools/g5-pilot-dispatch.ts#L387) |
| `owner_review.open` | `cli` / `owner` | `approval` | `owner-review` | [review mở card](../tools/g5-pilot-dispatch.ts#L460) |
| `owner_review.respond` | `cli` / `owner` | `approval` | `owner-review` | [approve gọi reviews.respond](../tools/g5-pilot-dispatch.ts#L469) |
| `effect.dispatch` | `worker` / `service` | `repository` | `execution` | [EffectBroker kiểm dispatch](../src/persistence/effects.ts#L109) |
| `agent.use` | `worker` / `service` | `agent` | `execution` | [execution adapter kiểm agent grant](../src/execution/adapter.ts#L157) |
| `grant.issue_root` | `cli` / `owner` | `agent`, `repository` | `access-control` | [prepare cấp hai grant](../tools/g5-pilot-dispatch.ts#L408) |
| `grant.revoke` | `cli` / `owner` | `agent`, `repository` | `access-control` | [revoke thu hồi hai builder grant](../tools/g5-pilot-dispatch.ts#L175) |

Owner đối chiếu từng row với [OPERATION_REGISTRY](../src/contracts/policy.ts#L68).
Ba operation cho planning và trình tự recommission nằm trong
[checklist chuyển policy digest](g5-mac-mini-checklist.md#chuyển-policy-digest-cho-planning-pilot).
Custodian cấp membership nghiệp vụ và grant `approve/owner-review` riêng.
Owner ký theo §2. Lượt revoke chạy riêng theo [checklist §4](g5-mac-mini-checklist.md#4-một-lượt-pilot-dương-tính).

Cấu hình JSON có các trường sau.

| Trường | Giá trị |
| --- | --- |
| `environmentId`, `rolePolicy`, `policyDigest`, `scope` | ID deployment, RolePolicy đã duyệt, digest từ `rolePolicyDigest(rolePolicy)` và Product scope đầy đủ. |
| `identities.owner`, `identities.worker` | Mỗi binding có `subject` gồm `actorId` và `principalId`, `externalId`, `epoch` và `proofFile`. Worker luôn cần `publicKeyFile`. Owner chỉ cần trường này lúc commission. Dùng hai subject, identity và signing key riêng. |
| `dispatch.attempt.workerProofPublicKey` | Commission và doctor cần đường dẫn đến public key Ed25519 PEM SPKI đã xác minh của attempt issuer. Dùng key riêng cho `identities.worker.publicKeyFile`. |
| `database` | Từng giá trị trỏ tới file DSN PostgreSQL một dòng có username và password. Cả bộ trỏ vào `127.0.0.1:55432/g5_runtime` cho pilot này. Bỏ query params và fragment khỏi DSN. Dùng percent-encoding cho ký tự đặc biệt trong password. Commission gửi SCRAM-SHA-256 verifier khi tạo role. |
| `githubReadbackTokenFile` | Đường dẫn tuyệt đối tới file installation token chỉ đọc của `gogo-runtime`. Dùng cho `reconcile` với các port cấu hình trực tiếp. |
| `custody` | `directory`, `witness` và `keyFile`. |
| `inventory` | `artifact` là inventory bytes canonical và `signature` là Ed25519 detached signature nhị phân. Inventory rỗng cũng phải ký. |
| `temporal` | Server dùng `pg:5432` trên private network. Host probe dùng `127.0.0.1:55432` và frontend dùng `127.0.0.1:7233`. `configFile` trỏ tới `production.yaml`. Persistence dùng `1.19`, visibility dùng `1.14`. `passwordFile` dành cho commission và pilot. `probePasswordFile` dành cho doctor. |

Với deployment dùng địa chỉ khác, toàn bộ DSN phải trỏ vào cùng host loopback
(`127.0.0.1`, `[::1]` hoặc `localhost`), port và database runtime.

| Key DSN | Login |
| --- | --- |
| `bootstrap` | Cluster bootstrap admin, dùng trong cửa sổ commission. |
| `migrator` | `g5_migrate` |
| `provision` | `g5_provision` |
| `control` | `g5_control` |
| `app` | `g5_exec_app`, đọc digest của worker pin để nạp execution deployment |
| `recovery` | `g5_recovery` |
| `verifier` | `g5_inventory_verifier` |
| `doctor` | `g5_doctor`, đọc migration ledger để đối chiếu thứ tự, tên và digest với release hiện tại, cùng recovery gate, Owner key pin và digest của worker pin |

Mỗi proof file chứa `{ claims, signature }`. Claims gồm `channel` (`cli` cho Owner, `worker` cho service worker), `externalId`, `sessionId`, `subject`, `scope`, `environmentId`, `policyDigest`, `expiresAt` theo ISO UTC. Tại thời điểm kiểm tra, proof phải còn hiệu lực và còn tối đa 30 phút. Signer được Owner duyệt ký ASCII của `canonicalDigest(claims)` bằng Ed25519. Mã hóa signature bằng base64url và lưu public key tương ứng dưới dạng PEM SPKI. Operator xác minh nguồn public key trước commission lần đầu.

Commission lưu DER SPKI Owner và SHA-256 của key vào `v2.g5_owner_key_pin` cùng lúc provision deployment và identity. Với pin chỉ có digest, chạy lại commission với đúng public key đã xác minh để bổ sung DER. Doctor dùng key từ pin nếu config bỏ `publicKeyFile`. Với config cũ, doctor đối chiếu file với digest đã lưu. Các lệnh dispatch lấy key từ pin trong database. Khi restore, giữ pin trong bản sao database và đối chiếu với key đã xác minh trước khi mở lại pilot.

Migration 0054 thêm `v2.g5_worker_key_pin`. Sau upgrade, chạy lại `commission` với public key attempt issuer đã xác minh để tạo pin còn thiếu. Commission lưu DER SPKI cùng SHA-256 và đọc lại digest trong transaction provision. Retry cùng key thành công. Key khác làm rollback transaction và giữ pin cũ. Sau restore, chạy `doctor` để đối chiếu pin trước khi mở lại pilot.

API cho #263 là `verifyG5OwnerApproval(sql, environmentId, key, expected, proof)` trong `src/persistence/g5-owner-key.ts`. Dùng connection có quyền đọc pin và lấy `expected` từ goal, review và plan hiện hành. Owner ký off-host ASCII của `canonicalDigest(claims)`, với claims `{ goalId, reviewId, planDigest, expiresAt }`. Gửi proof `{ claims, signature }` với signature base64url và expiry còn tối đa 5 phút. Helper kiểm pin, hiệu lực, signature và sự khớp của ba ID/digest trước khi caller cho phép approve.

Cài production inventory pin tại `/etc/gogo/brain/inventory-pin.json`, file root:root `0444` trong thư mục root:root `0755` trên read-only mount. Pin chứa `environment_id`, `inventory_digest`, `public_key_spki` và `key_id`. Áp dụng quy trình custody và ký inventory hiện hành. [Persistence runbook](persistence.md#restore-custody-and-erasure)

Trước commission, Owner gửi public key Ed25519 PEM SPKI qua kênh đã xác minh. Dùng checkout và preload đã được Owner duyệt. Giữ Owner proof, DSN và đường chạy command trong môi trường operator tin cậy, tách khỏi môi trường chạy code của builder.

### Khởi tạo hai schema Temporal

Dùng đúng cặp image `1.32.2` với digest từ release. [Temporal pins](../src/temporal/topology.ts)

Trên Mac mini, chạy `deploy/g5/host/g5-host.sh prepare` theo
[checklist §2](g5-mac-mini-checklist.md#2-postgresql-17-và-schema-temporal).
Kit build schema image từ hai image đã preload và pin digest trong
[Dockerfile schema](../deploy/g5/temporal/schema-tools.Dockerfile). PG17 cung cấp
`psql`, còn Temporal admin-tools cung cấp `temporal-sql-tool` và cây schema.
Kit chuyển schema script và hai file password trong `TEMPORAL_SECRETS_DIR` qua
stdin vào một Docker volume tạm trong VM `g5rt`. Schema tool đọc volume qua
mount read-only rồi kết nối PostgreSQL tại `pg:5432` trên private network.

Script in version hiện có của từng database, chạy setup ở version `0.0` cho database trống và update từ cây `versioned` tương ứng. Nếu persistence đã xong mà visibility còn trắng, chạy lại cùng script và hai secret file. Script đọc version từng DB trước khi quyết định bước tiếp theo. Nếu metadata dở dang hoặc version lệch pin, dừng và giữ output cùng PGDATA để đối chiếu.

Sau khi tạo schema, bootstrap operator tạo hai login `temporal_persistence_probe` và `temporal_visibility_probe` với password riêng. Dùng `\password` trong `psql` với `password_encryption = 'scram-sha-256'` để đặt password. Với mỗi login, cấp `CONNECT` vào database tương ứng, rồi trong database đó cấp `USAGE` trên schema `public` và `SELECT` trên `public.schema_version`. Giữ hai login độc lập với các role sở hữu datastore và lưu password vào hai file probe.

### Commission và doctor

```sh
node --import tsx tools/g5-pilot.ts commission "$COMMISSION_CONFIG"
```

Với deployment đang ở 0056, hoàn tất [gate 0056 → 0057](#nâng-cấp-0056--0057)
trước khi chạy `commission` có 0057 trong migration registry.
`commission` kiểm role graph và migration history, chạy default migration registry rồi bind deployment và hai identity bằng login provision. Recovery chỉ confirm khi đã nhận committed receipt và đọc lại gate còn đóng ở bước stage. Retry cùng input đọc lại cùng binding, custody và head. Khi log và witness thiếu một phần hoặc pin lệch, giữ cả evidence hiện có và kiểm tra với custodian.

Telegram review feedback dùng migration [0096_telegram_review_feedback.sql](../migrations/0096_telegram_review_feedback.sql) trong default registry của `commission`.

File `production.yaml` chứa credential của hai datastore. Chạy
`deploy/g5/host/g5-host.sh start-temporal` theo
[checklist §3](g5-mac-mini-checklist.md#3-preflight-commission-temporal-doctor).
Kit tạo `production-dynamic.yaml` với nội dung `{}` nếu file chưa tồn tại,
chuyển cả hai file qua stdin vào volume và mount volume read-only ở
`/etc/temporal/config`. Kit chạy `temporal-server --root /etc/temporal --env production start`
bằng image server đã pin. Frontend nghe trên interface container. Publish duy nhất `127.0.0.1:7233:7233` trên host và để các port membership, history, matching và worker trong private network.

Nếu kit báo `remove g5-temporal and re-run` do thiếu hoặc sai `USER=temporal`,
dùng `docker --context colima-g5rt rm g5-temporal` để gỡ container đã dừng,
giữ nguyên các volume rồi chạy lại `start-temporal`.

Tạo config doctor riêng với DSN `app` để kiểm tra receipt qua tenant RLS, DSN `doctor` để đọc gate và pin, `dispatch.attempt.workerProofPublicKey` để đối chiếu issuer, hai `probePasswordFile` để đọc schema version và proof còn hạn.

```sh
node --import tsx tools/g5-pilot.ts doctor "$DOCTOR_CONFIG"
```

Output thành công chứa deployment, hai subject, signed head, số receipt thấy qua tenant RLS và hai schema version cùng frontend health. Khi exit khác `0`, giữ tên check hỏng và xác minh đúng config, quyền, signed witness hoặc endpoint trước khi retry.

Khi dừng, quiesce worker rồi stop Temporal frontend và PostgreSQL. Giữ PGDATA của cả ba database, rendered config, denial log, witness và HMAC key. Khi resume, dùng cùng release pin, chạy lại schema script và `doctor`. Nghiệm thu host thật thuộc Owner.

Suite PostgreSQL + pgvector của `integration-postgres-a` (`npm run test:it:a`) giữ timeout 15 phút. Suite G5 cancellation và publication chạy ở `integration-postgres-b` (`npm run test:it:b`). Khi Fable kiểm tra lần tăng từ 7 lên 15 phút, lượt đỏ vẫn tiếp tục qua các bước restore và job của head `9279cc6` hoàn tất sau 5 phút 4 giây.

## Telegram host poll và handback V1

TG4 dùng bot V1 từ ref `telegram/bots/agent-manager/token` và binding của
run do `g5-pilot bind-telegram` trả về. Lưu receipt cùng release đã duyệt.
Trước khi bật TG4, chạy `commission` và `doctor` theo mục 7 với release này.
Migration registry gồm `0093_g5_owner_recovery.sql` và kết thúc ở migration
mới nhất trong registry của release đã cài. Bootstrap đối chiếu lịch sử qua registry
của release. TG4 dùng schema hiện có.
Sau khi build, cài release vào đường dẫn vật lý dưới `/opt/gogo/releases`.
Root sở hữu release, Node binary và các thư mục cha. Chỉ root được ghi các
đường dẫn đó. Giữ release bất biến khi service chạy. Plist mẫu chạy dưới
`gogo-runtime` và chỉ khởi động khi Owner chủ động bật.

Đặt cấu hình JSON root-owned, mode `0644`, tại đường dẫn vật lý
`/private/etc/gogo/telegram/config.json`. Tạo thư mục cha với mode `0755`.
Launcher yêu cầu đường dẫn vật lý vì `/etc` trên macOS là symlink.
Dùng các trường sau.

| Trường | Nguồn |
|---|---|
| `preloadSha256` | SHA-256 của `dist/production/src/entry/g5-telegram-preload.js` từ release đã duyệt |
| `environmentId`, `rolePolicy`, `scope`, `runId` | Cấu hình pilot dùng profile `telegram-v3` và cùng run đã bind |
| `bot` | `botId` và `username` đã duyệt, `tokenRef` là `/gogo-agentic/telegram/bots/agent-manager/token` |
| `route`, `reviewRef`, `grants` | `route` gồm `chatId`, `topicId`, `userId` từ ACL và topic của binding. `reviewRef` và hai grant ref `read`, `question` lấy từ receipt. Mỗi grant ref gồm `grantId`, `revision`, `revokeEpoch`. |
| `senderSessionId` | ID session ổn định cho binding Telegram của run |
| `gateFile`, `credentialRoot`, `forbiddenRoots` | Gate riêng ở đường dẫn vật lý. Credential root riêng trên host. Liệt kê các worktree, VM share và đường dẫn backup trong `forbiddenRoots`. |
| `appDsnFile`, `journal` | DSN loopback của `g5_exec_app`, cùng `directory`, `witness`, `keyFile` của denial journal đã commission |

Khởi tạo gate `closed`. Gate file root-owned, mode `0644`, cha mode
`0755`, và gogo-runtime chỉ có quyền đọc. Đặt token tại
`${credentialRoot}/gogo-agentic/telegram/bots/agent-manager/token`.
Token, app DSN và journal key thuộc gogo-runtime, file mode `0600` trong
thư mục cha mode `0700`. Token đi qua stdin theo quy trình custody V1.
Giữ token ngoài biến môi trường, argv, VM share và backup. Runtime chỉ
dùng app DSN. Provision dùng quy trình CLI riêng.

1. Kiểm custody trên cả hai VM/share và backup bằng marker giả trước khi
   cài token. Xác minh webhook trống và V1 đã dừng poll bot agent-manager.
   Đối chiếu bot ID, username, group, topic và Owner ACL với binding active
   của run. Chỉ mở gate trong cửa sổ Owner duyệt.
2. Thay gate nguyên tử thành `open`. Chạy launcher với `once` để thực
   hiện một lượt, hoặc cài plist mẫu thành LaunchDaemon root-owned và dùng
   `launchctl kickstart system/vn.gogo.g5.telegram` sau khi bootstrap job.
   Job chạy `service` để poll tuần tự. `getMe` phải khớp prefix token, bot ID
   và username trước `getUpdates`.
   `telegram_poll_busy` nghĩa là một process khác giữ lease bot. Service
   thử lại tối đa ba lần, chờ lần lượt 1, 2 và 3 giây.
3. `telegram_gate_closed` dừng service. `telegram_poll_conflict` (409),
   `telegram_poll_unresolved`, `telegram_host_binding_lost` hoặc
   `telegram_preload_pin` cũng dừng service. Plist giữ `KeepAlive` tắt.
   Với poll còn `open`, đối soát request/cursor trước khi khôi phục.
   Dùng đường `reset` có Owner authority và audit riêng. Launcher này
   chỉ nhận `once` hoặc `service`.
4. Handback V2 → V1 bắt đầu bằng thay gate nguyên tử thành `closed`.
   Chờ process hiện hành thoát sau khi ghi nhận phản hồi đã biết và nhả lease.
   Kiểm readback PG về poll state, cursor và disposition. Khi trạng thái
   còn `open` hoặc `conflict`, Owner đối soát qua đường recovery trước
   khi chuyển consumer. Dừng job launchd, xác minh V2 đã drain rồi mới
   deactivate/rebind và bật lại V1. Lưu bằng chứng cả hai chiều handover.
