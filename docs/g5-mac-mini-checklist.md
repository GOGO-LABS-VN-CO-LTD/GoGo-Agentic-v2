# Checklist commission G5 trên Mac mini

Dùng cho lần commission đầu của #287(a)/(b). Chạy các khối theo thứ tự của
luồng đã chọn. Mọi biến viết hoa nhận giá trị từ hồ sơ release hoặc output
của bước trước.
Giữ evidence theo cùng host, release SHA và run ID. Runbook chi tiết ở
[§1–§7](g5-host-runbook.md).

## 1. Owner bàn giao cho gogo-runtime

**Owner → `gogo-runtime`.** Chốt Mac mini, release SHA, cửa sổ, Node 22 theo
`package.json`, người giữ custody và đường dẫn tuyệt đối trên Mac tới thư mục đĩa VM chứa
volume của PostgreSQL. Nhận ba public key Ed25519 SPKI qua
kênh đã xác minh. Dùng key riêng cho Owner environment, worker identity
proof và attempt issuer. Owner ký `owner-proof.json` và approval trên máy riêng.
Custodian dùng khóa worker để ký `worker-proof.json` và khóa ký inventory để
tạo detached signature nhị phân sau khi sinh artifact. Xác minh pin và key ký inventory
theo [runbook §7](g5-host-runbook.md#7-commission-g5-runtime-trên-mac-mini).

Chọn một cách chuẩn bị config ở §1 và dùng khối shell tương ứng ở §4.

### Chuẩn bị thủ công từ template

**`gogo-runtime`.** Từ checkout release đã duyệt, sao chép template cho lần
đầu. Khối này kiểm tra cả hai đường dẫn trước khi ghi config.

```sh
set -eu
umask 077
: "${RELEASE_SHA:?SHA Owner đã duyệt}"
test "$(id -un)" = gogo-runtime
test "$(git rev-parse HEAD)" = "$RELEASE_SHA"
test "$(node -p 'process.versions.node')" = "$(node -p "require('./package.json').engines.node")"
export G5_ROOT="$HOME/g5"
export COMMISSION_CONFIG="$G5_ROOT/commission.json" DOCTOR_CONFIG="$G5_ROOT/doctor.json"
for config in "$COMMISSION_CONFIG" "$DOCTOR_CONFIG"; do
  if [ -e "$config" ] || [ -L "$config" ]; then
    printf 'Config already exists: %s\n' "$config" >&2
    exit 1
  fi
done
install -d -m 0700 "$G5_ROOT/inputs" "$G5_ROOT/journal" "$G5_ROOT/witness" "$G5_ROOT/temporal"
install -m 0600 deploy/g5/templates/commission.json "$COMMISSION_CONFIG"
install -m 0600 deploy/g5/templates/doctor.json "$DOCTOR_CONFIG"
test -z "$(ls -A "$G5_ROOT/journal")"
test ! -e "$G5_ROOT/witness/head.json" && test ! -L "$G5_ROOT/witness/head.json"
```

Điền cả hai config theo [runbook §7](g5-host-runbook.md#7-commission-g5-runtime-trên-mac-mini),
dùng cùng deployment, scope, RolePolicy đã duyệt và digest từ `rolePolicyDigest(rolePolicy)`.
Đồng bộ binding, public key, custody, DB target, Temporal target và thông tin
dispatch giữa hai file. Chuẩn bị `inventory.bin` dạng canonical, đặt
`inventory.artifact` trong cả hai config theo đường dẫn thực tế. Chuẩn bị
`owner-claims.json` và `worker-claims.json` với `channel` lần lượt là `cli`
và `worker`, cùng `externalId`, `sessionId`, `subject`, `scope`,
`environmentId` và `policyDigest` của lượt đã duyệt. Chuyển đến bước ký
chung bên dưới.

### Chuẩn bị bằng `g5-config-gen`

**Operator.** Chuẩn bị `G5_DECISIONS` là đường dẫn tới JSON dưới đây. Thay
toàn bộ giá trị trong dấu `<...>` bằng quyết định đã xác minh, rồi bỏ dấu
`<>`. Giữ `epoch` và `leaseEpoch` dưới dạng số JSON. Chọn hai session ID và
`runId` cho lượt đã duyệt. `createdAt`, `grantExpiresAt` là ISO UTC với
`0 < grantExpiresAt - createdAt ≤ 24 giờ`. Mọi đường dẫn là đường dẫn tuyệt
đối trên Mac mini. `dispatch.baseSha` là SHA của sandbox `refs/heads/main`.
Đặt `dispatch.tenantRoot` là home của `gogo-exec` và `worktreeRoot` dưới
`~/work` của tài khoản đó. JSON chỉ chứa quyết định và đường dẫn.

```json
{
  "identities": {
    "owner": { "epoch": "<owner-epoch>", "sessionId": "<owner-session-id>", "proofFile": "<owner-proof-path>", "publicKeyFile": "<owner-public-key-path>" },
    "worker": { "epoch": "<worker-epoch>", "sessionId": "<worker-session-id>", "proofFile": "<worker-proof-path>", "publicKeyFile": "<worker-public-key-path>" }
  },
  "database": {
    "bootstrap": "<bootstrap-dsn-path>", "migrator": "<migrator-dsn-path>", "provision": "<provision-dsn-path>",
    "control": "<control-dsn-path>", "app": "<app-dsn-path>", "recovery": "<recovery-dsn-path>",
    "verifier": "<verifier-dsn-path>", "verification": "<verification-dsn-path>", "doctor": "<doctor-dsn-path>"
  },
  "githubReadbackTokenFile": "<control-github-readback-token-path>",
  "custody": { "directory": "<journal-dir>", "witness": "<witness-path>", "keyFile": "<hmac-key-path>" },
  "inventory": { "signature": "<inventory-signature-path>" },
  "temporal": {
    "configFile": "<production.yaml-path>",
    "persistence": { "passwordFile": "<persistence-password-path>", "probePasswordFile": "<persistence-probe-password-path>" },
    "visibility": { "passwordFile": "<visibility-password-path>", "probePasswordFile": "<visibility-probe-password-path>" }
  },
  "dispatch": {
    "runId": "<run-id>", "createdAt": "<created-at>", "grantExpiresAt": "<grant-expires-at>",
    "namespace": "<temporal-namespace>", "agentId": "<builder-agent-id>", "approvalCapabilityId": "<approval-capability-id>",
    "repository": "<sandbox-checkout>", "tenantRoot": "<gogo-exec-home>", "worktreeRoot": "<worktree-root>",
    "credentialRef": "<credential-ref>", "baseSha": "<sandbox-sha>",
    "attempt": {
      "queueId": "<queue-id>", "leaseEpoch": "<lease-epoch>", "workerProofPublicKey": "<attempt-issuer-public-key-path>",
      "inventoryRoot": "<attempt-inventory-root>", "ledgerPath": "<publish-ledger-path>",
      "hostId": "<host-id>", "bootId": "<boot-id>", "daemonId": "<daemon-id>"
    }
  }
}
```

**`gogo-runtime`.** Từ checkout release đã duyệt, tạo thư mục cha riêng rồi
chạy generator. `G5_CONFIG_DIR` phải là thư mục mới, riêng cho lượt này.

```sh
set -eu
umask 077
: "${RELEASE_SHA:?SHA Owner đã duyệt}"
: "${G5_DECISIONS:?đường dẫn tuyệt đối tới decisions JSON}"
: "${G5_CONFIG_DIR:?đường dẫn tuyệt đối tới thư mục mới}"
test "$(id -un)" = gogo-runtime
test "$(git rev-parse HEAD)" = "$RELEASE_SHA"
test "$(node -p 'process.versions.node')" = "$(node -p "require('./package.json').engines.node")"
node --import tsx tools/g5-config-gen.ts "$G5_DECISIONS" "$G5_CONFIG_DIR"
export COMMISSION_CONFIG="$G5_CONFIG_DIR/commission.json"
export DOCTOR_CONFIG="$G5_CONFIG_DIR/doctor.json"
export G5_PILOT_CONFIG="$G5_CONFIG_DIR/pilot.json"
```

Generator ghi DSN `provision` vào `pilot.json` để production dispatch
preload tạo execution binding. Với preload này, cấp bundle chỉ đọc qua
`G5_GITHUB_READ_TOKEN_FILE` theo [runbook §5](g5-host-runbook.md#5-chạy-replay-và-lấy-receipt)
và bỏ trường `githubReadbackTokenFile` khỏi decisions JSON. Với các port
cấu hình trực tiếp, generator đưa đường dẫn đó vào `pilot.json`. Custodian
đặt token chỉ đọc của sandbox trong file thuộc `gogo-runtime`, mode `0600`,
ngoài worktree và vùng worker có thể đọc.

### Chuyển policy digest cho planning pilot

Ba operation bổ sung cho Product `gogo-labs/agentic-v2/g5-sandbox`.
Hai row evidence chỉ cho phép cùng Product scope (`sharedRead: false`).

| Operation | Principal · channel / role | Resource kind / ID | Purpose | Custody grant |
| --- | --- | --- | --- | --- |
| `effect.preplan_read` | `g5-worker` · `worker/service` | `tool` / `reasoning-launcher-openrouter` | `reason` | `effect.preplan_read` |
| `effect.preplan_read` | `g5-worker` · `worker/service` | `tool` / `reasoning-launcher-claude` | `reason` | `criticPreplanRead` |
| `evidence.read` | `g5-worker` · `worker/service` | `brain` / `g5-pilot-planning` | `reason` | `evidence.read` |
| `evidence.read` | `g5-owner` · `cli/owner` | `brain` / `g5-pilot-planning` | `reason` | `ownerEvidenceRead` |
| `evidence.export` | `g5-worker` · `worker/service` | `brain` / `g5-pilot-planning` | `verify` | `evidence.export` |
| `evidence.export` | `g5-owner` · `cli/owner` | `brain` / `g5-pilot-planning` | `verify` | `ownerEvidenceExport` |

1. Giữ gate gọi model đóng. Owner duyệt 15 operation và chuyển từ digest
   `49c179eb384fb62b942f4ebad7199bc5c1c3215814827abd925316eee4c9240f` sang
   `6ec0090ac661eb837389c0a51e35af9d2fc436019ce4e7f81f00d760ab91dac8`
   trước khi commission.
2. Sinh bundle mới từ release đã duyệt. Đối chiếu digest trong
   `commission.json`, `doctor.json`, `pilot.json` và cả hai file claims.
3. Owner ký lại owner proof trên máy riêng, custodian ký lại worker proof.
   Đối chiếu custody plan đã duyệt với digest mới. Dừng nếu proof hoặc
   custody plan còn ghim digest cũ.
4. Trên clone đã restore, áp migration `0083_deployment_transition.sql` qua
   migrator bằng login `g5_migrate`. Giữ gate gọi model đóng. Chuẩn bị JSON
   RolePolicy nguồn và [claims theo schema](../src/contracts/deployment-transition.ts)
   khớp baseline đã đo gồm environment, full release SHA, hai digest,
   delta #439, RUN/Goal/Workflow và lineage, recovery generation, plan digest,
   approval ID, nonce và expiry. Owner ký proof trên máy riêng.

   ```sh
   node --import tsx tools/g5-owner-sign.ts transition-deployment "$OWNER_KEY_FILE" owner.pub transition-claims.json transition-proof.json
   ./deploy/g5/host/g5-pilot.sh transition-deployment "$G5_PILOT_CONFIG" from-role-policy.json transition-proof.json
   ```

   Chạy lệnh thứ hai dưới `gogo-runtime` từ checkout của release Owner đã ký.
   `G5_PILOT_CONFIG` dùng bundle `TO`. Ba file đầu vào trên host dùng mode
   `0600`. Lưu receipt từ stdout và đối chiếu environment, hai digest, nonce.
   Nếu mất ACK, gửi lại cùng proof để đọc lại receipt.
5. Sau khi nhận receipt, recommission theo
   [runbook §7](g5-host-runbook.md#7-commission-g5-runtime-trên-mac-mini)
   bằng proof và custody plan đã ghim `TO`. Chỉ chạy `prepare --bind-legacy`
   khi `doctor` báo **READY** trên đúng deployment và digest `TO`.
   Cutover live #385 cần proof Owner riêng cho baseline thực đo.

Pilot #439 cần hai proof Owner ký trên máy riêng sau khi Goal và authority tương ứng
đã có. Claims dùng `version: 1`, `action: "issue-grant"`, `environmentId`,
`policyDigest`, `path: { scope, goalId }`, `grantId`, `grantee` và `issuedAt`.

- `kind: "builder-usage"` dùng subject `g5-worker` và `costCenterId` trong budget
  binding của Goal. Grant có hạn 24 giờ từ `issuedAt`. Trích object `usageBinding`
  từ output để cấp cho `gogo-exec` qua `G5_USAGE_BINDING_PATH`.
- `kind: "verification"` dùng subject `g5-owner` cùng `planId`, `taskId` và
  `expiresAt` Owner duyệt. Dùng object `grant` trong check khi ký verification
  receipt cho đúng execution run và SHA đã chuẩn bị.

```sh
node --import tsx tools/g5-owner-sign.ts grant "$OWNER_KEY_FILE" owner.pub grant-claims.json grant-proof.json
./deploy/g5/host/g5-pilot.sh issue-grant "$G5_PILOT_CONFIG" "$GOAL_ID" grant-proof.json
```

Lệnh host chạy dưới `gogo-runtime`. #385 cần dời REL, sinh lại artifacts, ký lại
proof gắn digest và chạy transition, giữ receipt rồi recommission trước khi diễn tập S-04b-2.

### TG-2 · Đổi policy Telegram sau khi drain lượt 1

Giữ planning gate và Telegram gate thực tế trên host ở trạng thái `closed`.
Dừng lane đang chạy, xác nhận backup đã thử restore và dùng cùng checkout
release đã duyệt cho cả hai bundle. Áp schema mới và chạy lại `commission`
với **bundle mặc định** để cấp quyền đọc checkpoint cho `g5_doctor`. Chạy
`doctor` trên bundle mặc định và lưu receipt lịch sử qua scoped reader.

1. Sinh bundle v3 bằng `g5-config-gen` với `policyProfile: "telegram-v3"`.
   Dùng thư mục v3 riêng và đường dẫn riêng cho hai identity proof. Giữ
   environment, scope, subject, epoch, database, custody và key hiện tại.
   Ký hai identity proof v3 bằng key đã dùng ở v2. Giữ nguyên cả bundle v2.
2. Trỏ symlink thư mục `G5_ACTIVE` tới bundle v2. Dùng đường dẫn qua symlink
   cho `pilot.json` và `doctor.json`. Các process đã drain phải nạp lại config
   từ symlink khi khởi động. Đo baseline dưới lock bằng hai gate file root-owned
   chứa `closed`. Lưu draft với mode 0600.

   ```sh
   umask 077
   node --import tsx tools/g5-pilot.ts telegram-transition-baseline \
     "$G5_ACTIVE" "$G5_V2_DIR" "$G5_V3_DIR" "$PLANNING_GATE" "$TELEGRAM_GATE" > "$TG_DRAFT"
   ```

3. Owner đối chiếu đường dẫn tuyệt đối của symlink `G5_ACTIVE`, full release SHA, 15 → 17 operation, hai policy digest,
   bundle digest, scope, key pin, schema, journal và số policy receipt.
   Bổ sung `version: 1`, `action: "transition-telegram-policy"`, nonce riêng
   và `expiresAt` UTC vào draft. Ký off-host bằng
   `g5-owner-sign transition-deployment` và bàn giao proof vào
   `$G5_V3_DIR/transition-proof.json` với mode 0600.
4. Giữ cả hai gate đóng trong suốt commit, activation và doctor.

   ```sh
   node --import tsx tools/g5-pilot.ts transition-telegram-policy \
     "$G5_ACTIVE" "$G5_V2_DIR" "$G5_V3_DIR"
   node --import tsx tools/g5-pilot.ts doctor "$G5_ACTIVE/doctor.json" --telegram-checkpoint
   ```

   CAS và receipt commit cùng transaction. Nếu process dừng khi DB đã ở v3
   và symlink còn ở v2, chạy lại đúng lệnh với cùng hai bundle và proof.
   Retry xác minh receipt, deployment hiện tại và baseline trước khi đổi
   symlink nguyên tử. Giữ gate đóng nếu giao dịch hoặc doctor báo lỗi. Lưu
   receipt ID, hai digest và readback scoped của receipt v2 trước khi xét mở
   lượt 2. Chạy checkpoint doctor trước khi có hoạt động mới vì baseline
   đối chiếu đúng số receipt và journal tại thời điểm chuyển.

### Ký và bàn giao artifact

Đối chiếu policy trong config với từng quyền ở [runbook §7](g5-host-runbook.md#7-commission-g5-runtime-trên-mac-mini)
và lấy Owner approval trước commission. Custodian chuẩn bị file và thư mục
đúng theo các đường dẫn đã khai. Giữ journal trống mode `0700`, witness chưa
tồn tại trong thư mục riêng, HMAC nhị phân ≥32 byte. Tách cả ba khỏi work
root, PGDATA, Temporal data và backup set, kể cả qua symlink.

Mỗi người ký dùng checkout release đã duyệt, private PEM Ed25519 mode `0600`
và `G5_CONFIG_DIR` trỏ đến thư mục chứa artifact cần ký trên máy của mình.
Đối chiếu claims với binding đã duyệt rồi điền `expiresAt` dạng ISO UTC
ngay trước khi ký proof, với `0 < TTL ≤ 30 phút` tại lúc ký.

**Owner trên máy riêng.** Đối chiếu `owner-claims.json`, ký bằng khóa Owner
và chuyển `owner-proof.json` cùng `owner.pub` qua kênh đã xác minh. Giữ
khóa Owner trên máy riêng để ký approval ở §4.

```sh
node --import tsx tools/g5-owner-sign.ts proof "$OWNER_KEY_FILE" owner.pub "$G5_CONFIG_DIR/owner-claims.json" owner-proof.json
```

**Custodian trên máy ký.** Đối chiếu `worker-claims.json` và ký proof bằng
khóa worker. Dùng đúng `inventory.bin` của lượt này, xác minh nguồn của
`inventory-pin.json` và ký inventory bằng khóa ký inventory của Custodian.

```sh
node --import tsx tools/g5-owner-sign.ts proof "$WORKER_KEY_FILE" worker.pub "$G5_CONFIG_DIR/worker-claims.json" worker-proof.json
node --import tsx tools/g5-owner-sign.ts inventory "$INVENTORY_KEY_FILE" inventory-pin.json "$G5_CONFIG_DIR/inventory.bin" inventory.sig
```

Bàn giao hai proof, hai public key SPKI tương ứng, public key riêng của
attempt issuer và `inventory.sig`. Đặt chúng tại đường dẫn có trong config.
Config, secret và public-key file phải là regular file thuộc `gogo-runtime`,
mode `0600` hoặc `0400`. Host administrator nhận pin qua kênh đã xác minh.
Lệnh ký approval chạy ở §4 sau khi Owner đọc review card.

Cấp quyền cho
`gogo-runtime` chạy Git trên checkout, tạo linked worktree và sở hữu
`g5-attempts` mode `0700` ngay dưới `tenantRoot` theo §3 runbook. Cấp quyền
cho `gogo-exec` dùng linked worktree và Git metadata của nó. Nếu Git cần
`safe.directory` khi hai tài khoản dùng chung checkout, chỉ thêm đường dẫn
tuyệt đối đã được Owner duyệt vào Git config của tài khoản chạy lệnh.

**Host administrator.** Cài pin đã xác minh ở
`/etc/gogo/brain/inventory-pin.json` trên read-only mount **trước commission**.
Pin phải chứa `environment_id`, `inventory_digest`, `public_key_spki` và
`key_id`. Xác minh từ host.

```sh
test "$(stat -f '%u:%g:%Lp' /etc/gogo/brain)" = '0:0:755'
test "$(stat -f '%u:%g:%Lp' /etc/gogo/brain/inventory-pin.json)" = '0:0:444'
```

**PASS** khi release, custody, file, key, pin và chữ ký inventory đối chiếu
được với bàn giao. **BLOCKED** nếu thiếu cửa sổ, pin, proof, key, signature,
custodian hoặc đường dẫn đĩa VM thực trên Mac. Đường dẫn bên trong container
hay volume trong VM tự nó chưa chứng minh được vị trí trên host.

## 2. PostgreSQL 17 và schema Temporal

**`gogo-runtime` và custodian.** Dùng shell login trên Mac mini, Colima
profile `g5rt` đang chạy và Docker context `colima-g5rt` trỏ tới
`$HOME/.colima/g5rt/docker.sock`. Preload ba image theo
[Dockerfile schema](../deploy/g5/temporal/schema-tools.Dockerfile) và
[Temporal pins](../src/temporal/topology.ts). Cần `jq`, PostgreSQL client
và Node theo release. Đặt checkout release đã duyệt dưới `/Users/gogo-runtime`.
Kit chuyển file từ Mac qua stdin vào Docker volume trong VM `g5rt`. Giữ
các thư mục password và Temporal config bên dưới `/Users/gogo-runtime/g5`.

- Mac mini hiện dùng `PG_NETWORK=g5rt-pg`, `G5_PG_PORT=55432`,
  `G5_RUNTIME_DB=g5_runtime` và `G5_BOOTSTRAP_LOGIN=g5_bootstrap`. Kit
  kiểm tra và dùng lại container `pg` cùng hai volume `g5rt-pgdata`
  và `g5rt-pgsecret`. Đối chiếu port, database và login với DSN.
- Để khởi tạo volume PGDATA rỗng, đặt `G5_PG_BOOTSTRAP_DIR` tới thư mục
  custody chứa `pg-superuser.password` mode `0600`, thuộc `gogo-runtime`.
  Dùng cùng password trong bootstrap DSN. Kit ghi bản sao vào volume
  `g5rt-pgsecret` với UID/GID `999:999`, mode `0400`.
- `TEMPORAL_SECRETS_DIR` là thư mục tuyệt đối chứa
  `temporal_persistence.password` và `temporal_visibility.password`,
  đều thuộc `gogo-runtime` và có mode `0600`. Kit đưa hai file vào một
  volume tạm cho schema tool và dọn volume khi tool kết thúc. Tại prompt
  tạo role, dùng password tương ứng với từng file. Dùng hai password riêng cho
  probe login và bàn giao vào `probePasswordFile` của doctor. Bản dành
  cho commission nằm trong `passwordFile` của từng datastore.

Nếu chuẩn bị PostgreSQL thủ công, tạo trước hai role owner tương ứng.
Với mỗi database Temporal mới, thu hồi quyền `PUBLIC` ngay sau khi tạo.

```sql
CREATE DATABASE temporal_persistence OWNER temporal_persistence;
REVOKE CONNECT, TEMPORARY ON DATABASE temporal_persistence FROM PUBLIC;
CREATE DATABASE temporal_visibility OWNER temporal_visibility;
REVOKE CONNECT, TEMPORARY ON DATABASE temporal_visibility FROM PUBLIC;
```

Với host kit, chạy [`g5-host.sh prepare`](../deploy/g5/host/g5-host.sh).

```sh
deploy/g5/host/g5-host.sh prepare
```

Nhập mật khẩu qua prompt. Ghi lại hai dòng `temporal_persistence=…`,
`temporal_visibility=…` và dòng `HOST_PGDATA=…`. Đối chiếu persistence `1.19`,
visibility `1.14`, server `pg:5432`, probe `127.0.0.1:55432` và frontend
`127.0.0.1:7233` với bộ config từ §1. Tám file DSN cùng trỏ vào
`127.0.0.1:55432/g5_runtime`. Mỗi DSN một dòng, password percent-encoded
khi cần, bỏ query và fragment.

Nếu `prepare` dừng giữa lúc tạo datastore và thu hồi quyền `PUBLIC`, chạy
lại với cùng biến và secret. Host kit chỉ mở lại datastore đang đóng khi
đúng owner và ACL còn nguyên trạng thái vừa tạo. Transaction thu hồi quyền
`PUBLIC` trước khi cho phép kết nối.

| Trường / file dưới `inputs/` | Login và phạm vi |
| --- | --- |
| `bootstrap` / `runtime-bootstrap.dsn` | Cluster bootstrap admin có quyền tạo role, cài vector và bootstrap trong cửa sổ commission |
| `migrator` / `runtime-migrator.dsn` | `g5_migrate`, chạy migration |
| `provision` / `runtime-provision.dsn` | `g5_provision`, bind deployment, identity và key pin |
| `control` / `runtime-control.dsn` | `g5_control`, control plane và đọc pin khi approve |
| `app` / `runtime-app.dsn` | `g5_exec_app`, app qua tenant RLS và đọc digest worker pin |
| `recovery` / `runtime-recovery.dsn` | `g5_recovery`, recovery gate |
| `verifier` / `runtime-verifier.dsn` | `g5_inventory_verifier`, verify inventory |
| `verification` / `runtime-verification.dsn` | `g5_check_ingest`, ghi signed verification cho pilot dispatch |
| `doctor` / `runtime-doctor.dsn` | `g5_doctor`, đọc gate và pin theo §7 |

Chuẩn bị mật khẩu cho các login G5 trước bootstrap. Commission tạo role và
áp quyền theo [bootstrap.sql](../deploy/g5/bootstrap.sql). Doctor dùng hai
DSN `app`, `doctor`.

**PASS** khi `prepare` exit 0, xác minh volume PGDATA trong VM, PG port,
ACL của hai database Temporal và hai probe đọc đúng schema version.
**BLOCKED** nếu thiếu image preload, custody, đĩa VM hoặc khi container,
volume, port hay ACL hiện hữu lệch. Giữ dữ liệu để điều tra.
Trong cửa sổ bootstrap, chạy lại `prepare` để ghi nhận cùng đường dẫn đĩa VM,
port, ACL và hai schema version. Đối chiếu dữ liệu trước và sau lần chạy lại.

## 3. Preflight, commission, Temporal, doctor

Nếu dùng checklist khi nâng từ 0056, phải qua
[gate 0056 → 0057](g5-host-runbook.md#nâng-cấp-0056--0057) trước `commission`.
**BLOCKED** nếu còn lease `held` từ 0056 hoặc attempt đã launch chưa reconcile.

**`gogo-runtime`.** Cần `COMMISSION_CONFIG` và `DOCTOR_CONFIG` từ §1, pin đã cài và biến
`HOST_PGDATA` là thư mục chứa file `datadisk` do `prepare` in ra và Owner
xác minh. Trên Colima 0.10.3, profile `g5rt` lưu `/var/lib/docker` (gồm các
volume PGDATA, PG secret và Temporal config) trên đĩa tại
`/Users/gogo-runtime/.colima/_lima/_disks/colima-g5rt/datadisk`.
Dùng `/Users/gogo-runtime/.colima/_lima/_disks/colima-g5rt` cho `HOST_PGDATA`.
Symlink `in_use_by` trong thư mục này phải phân giải về instance
`/Users/gogo-runtime/.colima/_lima/colima-g5rt`, nơi chứa đĩa OS.
Từ `.colima` xuống hai thư mục đĩa, mỗi thư mục phải thuộc `gogo-runtime`
và có mode `0700`. Preflight đối chiếu `HOST_PGDATA` sau khi phân giải symlink
và kiểm tra cả hai thư mục đĩa tách khỏi các work root. Giữ custody, denial
journal, witness và HMAC key ngoài cả hai thư mục đĩa, kể cả qua symlink.
Preflight cần cửa sổ bootstrap login để đọc PG17, `pg_available_extensions` và quyền `PUBLIC` của
hai database Temporal trước khi role G5 được cấp. Preflight trả `FAIL postgres
temporal_public_access` nếu còn `CONNECT` hoặc `TEMPORARY`, và `BLOCKED postgres
temporal_databases_unavailable` nếu thiếu database. `temporal.configFile` là
output chứa secret do commission render, tách khỏi JSON và các file password
đầu vào.

```sh
export HOST_PGDATA=/Users/gogo-runtime/.colima/_lima/_disks/colima-g5rt
npm run g5:preflight -- "$COMMISSION_CONFIG" "$DOCTOR_CONFIG" "$HOST_PGDATA"
```

Chỉ đi tiếp khi exit 0 và mọi check bắt buộc `PASS`. **BLOCKED** khi có
`BLOCKED` hoặc `FAIL`. Sửa nguyên nhân theo tên check. Giữ log đã lược
secret và chạy lại trước commission lần đầu.

```sh
node --import tsx tools/g5-pilot.ts commission "$COMMISSION_CONFIG"
TEMPORAL_CONFIG="$(jq -er '.temporal.configFile' "$COMMISSION_CONFIG")"
test -s "$TEMPORAL_CONFIG"
test -s "$(jq -er '.custody.witness' "$COMMISSION_CONFIG")"
psql -XAt -W -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$G5_PG_PORT" -U "$G5_BOOTSTRAP_LOGIN" \
  -d "$G5_RUNTIME_DB" -c "SELECT extname FROM pg_catalog.pg_extension WHERE extname = 'vector'"
```

**PASS** khi commission trả đúng deployment và signed head, witness đã
tồn tại và SELECT trả `vector`. **BLOCKED** nếu pin, bootstrap, journal hoặc
extension lỗi. Khi đạt **PASS**, chuẩn bị pilot config và thu hồi bootstrap
theo §4, rồi quay lại bước khởi động Temporal bên dưới.

**`gogo-runtime`.** Sau khi thu hồi bootstrap theo §4,
chạy lệnh sau với cùng `PG_NETWORK`, `G5_PG_PORT`,
`G5_BOOTSTRAP_LOGIN` và `COMMISSION_CONFIG`. Host kit đối chiếu image pin,
volume PGDATA và port loopback của PostgreSQL trước khi chuyển Temporal config
qua stdin. Server chạy với UID/GID của `gogo-runtime` và đọc
`production.yaml` cùng `production-dynamic.yaml` ở mode `0600` từ volume
read-only `g5rt-temporal-config`. Khi chạy lại, kit đối chiếu nội dung hai file
với bản đã chuyển vào volume. Lệnh chỉ báo thành công khi gRPC health của
`WorkflowService` ở `127.0.0.1:7233` trả `SERVING` trong 60 giây.

Nếu kit báo `remove g5-temporal and re-run` do thiếu hoặc sai `USER=temporal`,
gỡ container đã dừng bằng `docker --context colima-g5rt rm g5-temporal`,
giữ nguyên các volume rồi chạy lại lệnh bên dưới.

```sh
deploy/g5/host/g5-host.sh start-temporal
```

**`gogo-runtime`.** Dùng doctor config đã chuẩn bị. Có thể bỏ
`identities.owner.publicKeyFile` để doctor đọc pin. Giữ các proof còn hạn.

```sh
node --import tsx tools/g5-pilot.ts doctor "$DOCTOR_CONFIG"
```

**PASS** khi doctor trả đúng deployment, subject, signed head, receipt qua
RLS, hai schema version và frontend `serving`. **BLOCKED** nếu thiếu
readiness, version hoặc proof. Khi resume, giữ PGDATA, output, log, witness
và HMAC, làm theo [§7](g5-host-runbook.md#7-commission-g5-runtime-trên-mac-mini)
và chạy `doctor`. Tuyệt đối không xóa witness để preflight xanh.

## 4. Một lượt pilot dương tính

**`gogo-runtime` và custodian.** Ngay sau khi commission đạt **PASS** ở §3,
chạy một trong hai khối dưới đây theo cách đã chọn ở §1 để có pilot config
và xóa file DSN bootstrap trên host.
Custodian thu hồi file `pg-superuser.password` trong custody trên Mac và
thu hồi hoặc rotate credential bootstrap đã cấp cho cửa sổ commission.
Entrypoint của container `pg` cần bản sao trong volume `g5rt-pgsecret` khi
restart. Việc giữ file trong volume cần đi cùng bước thu hồi hoặc rotate
credential trong PostgreSQL. Hoàn tất rồi quay lại §3 để chạy `start-temporal`
và `doctor` trước pilot.

**Luồng thủ công.** Tạo `pilot.json` mode `0600` từ commission config để
giữ binding và các DSN cần cho lượt pilot. Khối này từ chối ghi đè pilot
config có sẵn và gỡ file vừa tạo nếu xóa DSN thất bại.

```sh
umask 077
export G5_PILOT_CONFIG="$G5_ROOT/pilot.json"
node --input-type=module - "$COMMISSION_CONFIG" "$G5_PILOT_CONFIG" <<'NODE'
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';

const [commissionPath, pilotPath] = process.argv.slice(2);
const config = JSON.parse(readFileSync(commissionPath, 'utf8'));
const bootstrapPath = config.database.bootstrap;
if (typeof bootstrapPath !== 'string' || !isAbsolute(bootstrapPath)) throw new Error('invalid bootstrap DSN path');
delete config.database.bootstrap;
writeFileSync(pilotPath, JSON.stringify(config, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
try {
  rmSync(bootstrapPath, { force: true });
} catch (error) {
  rmSync(pilotPath);
  throw error;
}
NODE
```

**Luồng generator.** Dùng `G5_PILOT_CONFIG` đã sinh ở §1 và xóa file DSN
bootstrap theo đường dẫn trong commission config.

```sh
set -eu
test -f "$G5_PILOT_CONFIG"
node --input-type=module - "$COMMISSION_CONFIG" <<'NODE'
import { readFileSync, rmSync } from 'node:fs';
import { isAbsolute } from 'node:path';

const [commissionPath] = process.argv.slice(2);
const config = JSON.parse(readFileSync(commissionPath, 'utf8'));
const bootstrapPath = config.database.bootstrap;
if (typeof bootstrapPath !== 'string' || !isAbsolute(bootstrapPath)) throw new Error('invalid bootstrap DSN path');
rmSync(bootstrapPath, { force: true });
NODE
```

**`gogo-runtime`.** Cần config dispatch theo
[§1](g5-host-runbook.md#1-chuẩn-bị-một-task-pilot), proof mới, Owner grant và
trusted preload có route thật. Dùng `G5_PILOT_CONFIG` với `umask 077`
và thư mục evidence riêng `E`.

```sh
pilot() { node --import tsx --import "$G5_DISPATCH_PRELOAD" tools/g5-pilot.ts "$@"; }
pilot prepare "$G5_PILOT_CONFIG" >"$E/prepare.json"
export GOAL_ID="$(jq -er '.path.goalId' "$E/prepare.json")"
pilot review "$G5_PILOT_CONFIG" "$GOAL_ID" >"$E/review.json"
export REVIEW_ID="$(jq -er '.reviewId' "$E/review.json")"
export PLAN_DIGEST="$(jq -er '.planDigest' "$E/review.json")"
export SCOPE_EPOCH="$(jq -er '.scopeEpoch' "$E/review.json")"
REPOSITORY_ID="$(jq -er '.repositoryId' "$E/prepare.json")"
```

**PASS** khi có đúng một task cho `g5-proof.txt`, đúng scope, grant,
sandbox repo/installation và base SHA/ref. **BLOCKED** khi route, issuer,
proof hoặc quyền thiếu. Giữ nguyên run ID khi retry.

**Owner trên máy riêng.** Đọc card, đối chiếu Goal, review, plan digest,
grant refs, repository và base như [§2](g5-host-runbook.md#2-owner-duyệt-và-worker-claim).
Tạo `approval-claims.json` với `goalId`, `reviewId`, `planDigest`
từ card và `expiresAt` ISO UTC, giới hạn bởi deadline của review và tối
đa 5 phút kể từ lúc ký.

```sh
node --import tsx tools/g5-owner-sign.ts approval "$OWNER_KEY_FILE" owner.pub approval-claims.json approval.json
```

Gửi `approval.json` qua kênh riêng. **PASS** khi approval khớp card và
còn hạn. **BLOCKED** nếu tuple lệch, thiếu custody hoặc hết hạn.

**`gogo-runtime`.** Nhận `APPROVAL_FILE` từ Owner. Kiểm tuple trong
`.claims` khớp card trước khi dùng expiry và signature.
Lấy `SCOPE_EPOCH` từ card. `ATTEST_EXPIRES_AT` là hạn worker proof UTC đã
chốt cho lượt chạy và replay, tối đa mười phút kể từ lúc attest. Lưu claim ID
vào `G5_CLAIM_REQUEST_FILE` theo bước 2 của host runbook và dùng lại file đó khi retry.

```sh
jq -e --arg goal "$GOAL_ID" --arg review "$REVIEW_ID" --arg plan "$PLAN_DIGEST" \
  '.claims | .goalId == $goal and .reviewId == $review and .planDigest == $plan' "$APPROVAL_FILE" >/dev/null
EXPIRES_AT="$(jq -er '.claims.expiresAt' "$APPROVAL_FILE")"
OWNER_SIGNATURE="$(jq -er '.signature' "$APPROVAL_FILE")"
pilot approve "$G5_PILOT_CONFIG" "$GOAL_ID" "$REVIEW_ID" "$PLAN_DIGEST" "$EXPIRES_AT" "$OWNER_SIGNATURE"
CLAIM_REQUEST_ID="$(cat "${G5_CLAIM_REQUEST_FILE:?saved claim ID file}")"
run_pilot() { verb="$1"; shift; pilot "$verb" "$G5_PILOT_CONFIG" "$GOAL_ID" "$PLAN_DIGEST" "$SCOPE_EPOCH" "${CLAIM_REQUEST_ID:?saved claim ID}" "$@"; }
run_pilot await-claim >"$E/claim.json"
run_pilot export >"$E/export.json"
run_pilot attest "$ATTEST_EXPIRES_AT" >"$E/attest.json"
jq -e '.admitted == true' "$E/claim.json"
```

**PASS** khi claim có đúng path, digest, epoch, approval ID và request ID của
lượt, admission vẫn mở và export/attest thành công. Đối chiếu claim với
request theo [§4](g5-host-runbook.md#4-đối-chiếu-claim-và-admission). Bàn giao
manifest, request và proof theo [§3](g5-host-runbook.md#3-operator-xuất-manifest-và-chuẩn-bị-host).
**BLOCKED** nếu route thiếu, claim rỗng, admission đóng hoặc binding lệch.

**Bước 80 BLOCKED** cho tới khi custodian cập nhật kit ngoài repo
`g5-pilot-80-execution.sh` theo release. Kit hiện export PEM của GitHub App.

**Owner và custodian.** Mint trên máy Owner, pin public key receipt qua kênh
độc lập và bàn giao token bundle riêng cho UID 502 theo §3 host runbook.
Kiểm file `0600`, một hard link, ngoài share và state có thể ghi. Entry
kiểm scope sandbox, receipt và TTL `deployment.timeoutMs + 120_000 ms` trước
launch. Sau publish/replay, thu hồi token hoặc chờ hết hạn rồi dọn bundle.

**`gogo-exec` UID 502.** Hoàn tất khối host preload của §3, có `REQ`,
`G5_MANIFEST_PATH`, `G5_WORKER_PROOF`, checkout ngoài `~/work`, daemon/boot
khớp, image pin đúng, egress và observer đã sẵn sàng theo §5.
Trước lượt chạy đầu, custodian phải xác nhận `G5_STOP_AUTHORITY_KEY` khớp
dòng `v2.g5_stop_authority` của environment theo
[§3](g5-host-runbook.md#3-operator-xuất-manifest-và-chuẩn-bị-host).
**BLOCKED** cho tới khi `key_matches = true`.

```sh
test "$(id -un):$(id -u)" = 'gogo-exec:502'
run_g5() { node --import tsx --import ./src/entry/g5-host-preload.ts src/entry/execution.ts "$REQ"; }
run_g5 >"$E/publish.json"
run_g5 >"$E/replay.json"
jq -e '.status == "published"' "$E/publish.json"
test "$(jq -cS . "$E/publish.json")" = "$(jq -cS . "$E/replay.json")"
```

**PASS** khi có receipt published và replay cùng request trả nguyên receipt.
**BLOCKED** nếu thiếu route, quyền, mount/process evidence hoặc replay lệch.
Giữ lease và slot khi stop chưa xác minh.

**`gogo-exec`.** Sau khi publish và replay khớp, xác minh
`verified_stopped` và zero host process trong inventory. Dừng mọi writer
vào inventory và ledger cho đến khi bàn giao xong. Lấy
`G5_INVENTORY_ROOT` và `G5_LEDGER_PATH` từ shell preload của `gogo-exec`
cho cùng lượt chạy. §3 runbook ghi mặc định dưới
`/Users/gogo-exec/.local/state/gogo/g5`.
Tạo staging riêng dưới `/tmp` trên cùng filesystem với đích handover.

```sh
set -eu
umask 077
test "$(id -un)" = gogo-exec
: "${G5_INVENTORY_ROOT:?preload inventory}" "${G5_LEDGER_PATH:?preload ledger}"
test -d "$G5_INVENTORY_ROOT" && test ! -L "$G5_INVENTORY_ROOT" || exit 1
snapshot="$(mktemp -d /tmp/g5-receipt.XXXXXX)"
trap 'if [ -n "$snapshot" ]; then rm -rf "$snapshot"; fi' 0
mkdir -m 0700 "$snapshot/inventory"
mkdir -m 0700 "$snapshot/source"
copy_regular() {
  test -f "$1" && test ! -L "$1" || return 1
  cp -RP "$1" "$2"
  test ! -L "$2" && test -f "$2" || return 1
  chmod 0600 "$2"
}
for record in "$G5_INVENTORY_ROOT"/*.json; do
  copy_regular "$record" "$snapshot/inventory/${record##*/}"
done
copy_regular "$G5_LEDGER_PATH" "$snapshot/source/publish.sqlite"
if [ -e "$G5_LEDGER_PATH-wal" ] || [ -L "$G5_LEDGER_PATH-wal" ]; then
  copy_regular "$G5_LEDGER_PATH-wal" "$snapshot/source/publish.sqlite-wal"
fi
node --input-type=module - "$snapshot/source/publish.sqlite" "$snapshot/publish.sqlite" <<'NODE'
import { DatabaseSync, backup } from 'node:sqlite';

const [source, destination] = process.argv.slice(2);
const ledger = new DatabaseSync(source, { readOnly: true });
try {
  await backup(ledger, destination);
} finally {
  ledger.close();
}
NODE
chmod 0600 "$snapshot/publish.sqlite"
rm -r "$snapshot/source"
printf '%s\n' "$snapshot"
snapshot=
```

SQLite backup lấy cả dữ liệu đã commit trong WAL từ bản sao staging. Bàn
giao đường dẫn staging tuyệt đối cùng publish receipt và request.

**Host administrator.** Đặt `G5_RECEIPT_STAGING` thành đúng đường dẫn staging
vừa nhận. Chỉ chuyển ownership của cây staging, dùng physical traversal
để tránh follow symlink.

```sh
chown -RP gogo-runtime "${G5_RECEIPT_STAGING:?gogo-exec receipt staging}"
```

**`gogo-runtime`.** Đặt `RECEIPT_ROOT` thành thư mục cha chung của
`dispatch.attempt.inventoryRoot` và `dispatch.attempt.ledgerPath` trong
pilot config, mặc định `/Users/gogo-runtime/g5/receipt`. Giữ tên đích
`inventory` và `publish.sqlite`. Thư mục cha của `RECEIPT_ROOT` phải tồn
tại và thuộc `gogo-runtime`. Mỗi lượt dùng một đích mới. Nếu đã bàn giao
cùng lượt, dùng lại snapshot đã xác minh.

```sh
set -eu
: "${G5_RECEIPT_STAGING:?gogo-exec receipt staging}" "${RECEIPT_ROOT:?receipt destination}"
if [ -e "$RECEIPT_ROOT" ] || [ -L "$RECEIPT_ROOT" ]; then
  printf 'Receipt destination already exists: %s\n' "$RECEIPT_ROOT" >&2
  exit 1
fi
test -d "$G5_RECEIPT_STAGING" && test ! -L "$G5_RECEIPT_STAGING" || exit 1
node -e 'require("node:fs").renameSync(process.argv[1], process.argv[2])' "$G5_RECEIPT_STAGING" "$RECEIPT_ROOT"
```

**BLOCKED** nếu stop chưa xác minh, còn writer, snapshot lỗi hoặc
path/owner lệch.

**`gogo-runtime`.** Đối chiếu request và publish receipt cùng run. Dùng
hai đường dẫn snapshot trong config rồi chạy receipt và reconcile.

```sh
run_pilot receipt >"$E/local-receipt.json"
run_pilot reconcile >"$E/reconciled.json"
SHA="$(jq -er '.sha' "$E/publish.json")"
jq -e --arg sha "$SHA" '.stop == "verified_stopped" and .hostProcesses == 0 and .preparedSha == $sha' "$E/reconciled.json"
```

**Owner trên máy riêng.** Chạy khối readback GitHub ở
[§5](g5-host-runbook.md#5-chạy-replay-và-lấy-receipt) với request, publish
receipt và token sandbox chỉ đọc. **PASS** khi đúng một PR, đúng SHA/ref/base
và sole parent, chỉ đổi `g5-proof.txt`. Sau readback, xác minh
`verified_stopped`, zero host process, lease released và bằng chứng writer
thứ hai theo [§6](g5-host-runbook.md#6-reconcile-lease). **BLOCKED** nếu
`stop_unconfirmed`, `quarantined`, thiếu evidence hoặc remote outcome chưa
rõ. Giữ lease và slot để đối chiếu.

Sau publish, claim ở `leased` dù lease đã `released`. Từ migration 0059,
chạy `reconcile` với DSN `control` đã cấp cho `gogo-runtime`. Đọc lại
execution và claim của đúng attempt. Cả hai phải ở `succeeded` trước khi
scheduler cấp claim cho task phụ thuộc.

**`gogo-runtime` với binding `g5-owner` qua `cli`.** Dùng `REPOSITORY_ID` nội
bộ từ `prepare` để thu hồi cả hai builder grant theo [runbook §2](g5-host-runbook.md#2-owner-duyệt-và-worker-claim).
RolePolicy cho phép role `owner` dùng `grant.revoke` trên `agent` và
`repository` với purpose `access-control`.

```sh
node --import tsx tools/g5-pilot.ts revoke "$G5_PILOT_CONFIG" "$GOAL_ID" "$REPOSITORY_ID" >"$E/revoked.json"
```

**PASS** khi hai ref thu hồi khớp builder grants, ledger có hai dòng
`revoke_grant` và retry `await-claim` cùng binding trả
`BLOCKED dispatch/repository`. **BLOCKED** nếu thiếu quyền hoặc evidence
thu hồi. Lưu evidence Owner để đối chiếu AC live theo §6.
