# Telegram poll service trên Mac mini (#357)

Tài liệu này áp cho Mac mini DEV. Nó mô tả cách chạy poll service hằng ngày, cách đọc health,
cách chuyển bot từ V1 sang V2 và cách quay lại V1. Release, config, gate và token custody vẫn làm
theo mục "Telegram host poll và handback V1" trong [g5-host-runbook.md](g5-host-runbook.md).
Ở đây không có bước nào đổi bot thật hay đưa token vào argv, env hoặc git.

Từ #357, plist bật `RunAtLoad` và `KeepAlive`. Nếu chỗ nào khác nói service chỉ chạy khi Owner tự
bật, hoặc plist tắt `KeepAlive`, thì tài liệu này đúng với plist hiện tại.

`g5-host-runbook.md` là tài liệu Golden nên giữ nguyên câu chữ cũ. Những chỗ runbook nói khác plist
và launcher hiện tại, tài liệu này thay thế:

- Plist mẫu chạy dưới `gogo-runtime`. launchd chạy lại service khi process thoát và sau khi máy khởi
  động lại. Gate quyết định service có poll hay không.
- Bước 3 của mục Telegram trong runbook: `telegram_gate_closed`, `telegram_poll_conflict` (409),
  `telegram_poll_unresolved`, `telegram_host_binding_lost` hoặc `telegram_preload_pin` chỉ dừng
  **lượt đang chạy**. launchd (`KeepAlive`) chạy lại sau 30 giây. Mỗi lần chạy lại đều kiểm lại gate,
  binding, pin và lane PG trước `getUpdates`, nên lane đã `conflict` hoặc `open` vẫn dừng ở
  `telegram_poll_unresolved`. Với poll còn `open`, đối soát request/cursor trước khi khôi phục, qua
  đường `reset` có Owner authority và audit riêng.
- Launcher nhận `once`, `service`, `health`, `wait-closed` và `wait-ready`.

Launcher và plist ở đây là của G5 pilot. Entry production của Telegram (`telegram-production`, P1)
là deployment riêng với policy riêng, không dùng tài liệu này.

## Cấu hình pilot

Config host của pilot theo bảng trường trong mục "Telegram host poll và handback V1" của
[g5-host-runbook.md](g5-host-runbook.md), thêm trường sau:

| Trường | Ý nghĩa |
|---|---|
| `publicationLedgerPath` | Đường dẫn tuyệt đối từ `dispatch.attempt.ledgerPath` của pilot để xác minh PR và head SHA (#572, `/goal-status`). |

## Service chạy thế nào

[Plist mẫu](../deploy/g5/host/vn.gogo.g5.telegram.plist.example) cài thành LaunchDaemon
`vn.gogo.g5.telegram`:

| Khoá | Giá trị | Ý nghĩa |
|---|---|---|
| `UserName` | `gogo-runtime` | Launcher chỉ chạy dưới user này |
| `RunAtLoad` | `true` | Sau khi máy khởi động lại, service tự chạy lại |
| `KeepAlive` | `true` | Process thoát vì bất kỳ lý do gì thì launchd chạy lại |
| `ThrottleInterval` | `30` | Hai lần khởi động cách nhau ít nhất 30 giây |
| `G5_TELEGRAM_STATE` | `/private/var/gogo/telegram/state.json` | Dòng trạng thái service ghi khi bắt đầu và kết thúc mỗi lượt |

Mỗi lần service chạy lại, nó qua lại đủ các bước kiểm tra như lần đầu. Vì vậy restart không
bỏ qua lần dừng nào đã được chủ ý đặt ra:

- **Gate đóng thì không poll, không gửi.** Preload đọc gate trước khi đọc token. Lượt poll
  kiểm gate trước `getUpdates`, trước khi xử lý từng update và trước khi gửi.
  Test PG `#352 Telegram host gate fences dispatch and reply` chứng minh điều này.
- **Mỗi bot chỉ có một consumer V2.** Process thứ hai cho cùng bot dừng ở
  `telegram_poll_busy` vì advisory lock (#475). Xem test PG `#352 Telegram host lease and conflict stop`.
- **Không giành bot với V1.** Telegram trả 409 khi có consumer khác hoặc bot còn webhook. Lane
  PG khi đó chuyển sang `conflict`. Các lần chạy sau dừng ở `telegram_poll_unresolved` và
  không gửi `getUpdates` nữa, cùng test PG ở trên. Lane chỉ mở lại qua đường `reset` có
  Owner authority, theo bước 3 của runbook.
- **Mất binding, sai pin preload, sai custody token hay sai bot identity** đều bị chặn lại
  trước `getUpdates` ở mỗi lần chạy.

Restart **không** tự khôi phục một request `getUpdates` đang dở. Lane PG mở request trước khi
gọi `getUpdates` và chỉ đóng lại khi nhận được phản hồi rõ ràng. Lane giữ trạng thái `open`, và
mọi lần chạy sau dừng ở `telegram_poll_unresolved`, khi một trong các việc sau xảy ra trong lúc
long poll:

- mất mạng hoặc máy ngủ (`telegram_https_unresolved`);
- Telegram trả 5xx (`telegram_poll_response_unresolved`);
- process bị giết: mất điện, `kickstart -k`, hoặc `bootout` khi gate còn mở.

Health khi đó báo `owner_reset`. Đừng tự reset lane. Owner đối soát rồi dùng đường `reset` của
runbook. Chỉ lỗi xảy ra trước khi mở request mới tự hết sau khi chạy lại: mất mạng lúc `getMe`,
PostgreSQL chưa sẵn sàng, hay DB tạm lỗi. Khi lane đã latch mà gate còn mở, mỗi lần chạy lại vẫn
gọi `getMe` rồi mới dừng ở `telegram_poll_unresolved`. Lần chạy đó không gọi `getUpdates`.

**Reply trả lời lệnh gửi nhiều nhất một lần.** Trước khi gửi reply, lượt poll ghi disposition
`reply` và đẩy cursor qua update đó trong cùng transaction. Nếu Telegram đã nhận reply nhưng
client mất response, hoặc process bị giết giữa lúc gửi, lần chạy sau poll từ offset mới và
không gửi lại. Reply có thể không tới nơi: lượt đó dừng với `telegram_https_unresolved` hoặc
`telegram_reply_unconfirmed`, và Owner gõ lại lệnh. Card thông báo đi qua outbox riêng có
trạng thái `delivery_unknown` (#355), không đi qua đường này.

**429 của Telegram.** Khi `getUpdates` nhận 429 kèm `retry_after`, service ghi mốc
`notBefore` vào file state rồi chờ. Nếu process chết và launchd chạy lại, process mới đọc mốc đó
và chờ tiếp. Trong thời gian chờ, supervisor kiểm tra gate sau mỗi lần ngủ tối đa 5 giây.
Nếu gate đóng, `wait-closed` có thể xác nhận. Mở lại gate vẫn phải chờ tới `notBefore`.

## Health

Chạy health dưới `gogo-runtime` (hoặc root) để lệnh thấy được process service:

```sh
REL=/opt/gogo/releases/<release-đã-duyệt>
STATE=/private/var/gogo/telegram/state.json
tg() { sudo -u gogo-runtime env G5_TELEGRAM_STATE="$STATE" ${2:+G5_TELEGRAM_SINCE="$2"} "$REL/deploy/g5/host/g5-telegram-once.sh" "$1"; }
tg health
```

Lệnh này chỉ đọc file state, không đọc token. Output có đúng một dòng JSON, ví dụ
`{"health":"ok","status":"polling","code":null,"ageSeconds":12,"at":1766563200,"lastOk":1766563188}`.

- `status` là trạng thái service ghi: `polling` (một lượt đang chạy từ `at`), `waiting` (đang chờ
  `retry_after`), `completed` hoặc `blocked` (kết quả của lượt kết thúc lúc `at`).
- `lastOk` là lúc process hiện tại xong lượt poll gần nhất.

| Exit | `health` | Nghĩa | Việc cần làm |
|---|---|---|---|
| 0 | `ok` | Một lượt đang chạy và process còn sống, bất kể đã chạy bao lâu. Hoặc lượt gần nhất xong trong vòng 120 giây và process còn sống | Không cần làm gì. `ageSeconds` của `polling` là thời gian của lượt hiện tại |
| 3 | `gate_closed` | Gate đóng, service không poll và không gửi | Bình thường khi đang handback hoặc ngoài cửa sổ |
| 2 | `owner_reset` | 409, lane `conflict`/`open` hoặc cursor conflict | Giữ gate đóng, kiểm V1 hoặc webhook, rồi đối soát và `reset` theo runbook bước 3 |
| 1 | `rate_limited` | Telegram yêu cầu chờ, process đang chờ | Không làm gì. Service tự poll lại khi hết hạn |
| 1 | `blocked` | Lượt gần nhất dừng với `code` khác | launchd chạy lại sau 30 giây. Lỗi mạng/DB trước `getUpdates` (`telegram_https_unresolved` lúc `getMe`, `telegram_once_failed`, `telegram_host_failed`) tự hết khi hạ tầng hồi lại. Nếu lỗi xảy ra giữa long poll, lần chạy sau sẽ báo `owner_reset`. Lỗi custody, pin, binding hay config thì đóng gate rồi sửa |
| 1 | `stale` | Process ghi trong file đã chết giữa lượt, hoặc hơn 120 giây sau một kết quả mà chưa có lượt mới | Service không chạy: `sudo launchctl print system/vn.gogo.g5.telegram` |
| 1 | `missing` / `malformed` | Chưa có file state hoặc file sai định dạng | Kiểm thư mục state và plist |

File state chỉ có `status`, mã public, exit code, thời điểm (epoch giây), PID của service và mốc
`notBefore`. Không có token, update, reply hay đường dẫn trong đó. Service từ chối chạy khi đường
dẫn state là thư mục hoặc symlink (`telegram_host_state`).

Các bước handover dùng hai lệnh chờ của launcher. Mỗi lệnh chỉ nhận kết quả mới hơn mốc
`G5_TELEGRAM_SINCE` (epoch giây) mà Owner ghi ngay sau thao tác của mình:

- `tg wait-closed "$t"` chờ một kết quả `gate_closed` kết thúc lúc `at > t`.
- `tg wait-ready "$t"` chờ service còn sống có một lượt poll xong lúc `lastOk > t`.

Quá 180 giây thì lệnh in `telegram_host_wait_timeout` và trả exit 1: **dừng chuỗi lệnh ở đó**.
Hàm `gate` thay gate nguyên tử:

```sh
gate() {  # $1 open|closed; GATE là gateFile trong /private/etc/gogo/telegram/config.json
  sudo /bin/sh -eu -c '
    case "$1" in open|closed) ;; *) exit 1 ;; esac
    tmp=$(mktemp "$2.XXXXXX")
    trap "rm -f \"\$tmp\"" EXIT
    printf "%s\n" "$1" > "$tmp"
    chown root:wheel "$tmp"
    chmod 0644 "$tmp"
    mv -f "$tmp" "$2"
  ' sh "$1" "$GATE"
}
```

## Cài lần đầu (Owner chạy trên mini)

Làm xong mục Telegram của runbook trước: release root-owned, config, gate `closed`, token
custody. Gate vẫn đóng trong toàn bộ phần cài đặt. Chạy các lệnh trong cùng shell đã định nghĩa
`REL`, `STATE`, `tg` và `gate` ở mục Health, cùng
`GATE=<gateFile trong config>`.

```sh
PLIST=/Library/LaunchDaemons/vn.gogo.g5.telegram.plist
sudo install -d -o root -g wheel -m 0755 /private/var/gogo
sudo install -d -o gogo-runtime -g "$(id -gn gogo-runtime)" -m 0755 /private/var/gogo/telegram
sudo /bin/sh -eu -c '
  tmp=$(mktemp "$2.XXXXXX")
  trap "rm -f \"\$tmp\"" EXIT
  sed "s#/opt/gogo/releases/RELEASE#$1#g" "$1/deploy/g5/host/vn.gogo.g5.telegram.plist.example" > "$tmp"
  plutil -lint "$tmp"
  chown root:wheel "$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$2"
' sh "$REL" "$PLIST"
```

Sau đó bật service theo bước 2 của mục "Chuyển bot V1 → V2". Khi đổi sang release mới: làm
mục "Quay lại V1" tới hết bước 3, cài plist mới bằng lệnh trên, rồi làm lại bước 2–3 của mục
chuyển bot.

## Chuyển bot V1 → V2

Tại mỗi thời điểm chỉ một bên được poll bot `agent-manager`. V1 `vn.gogo.agentic.serve` là
LaunchAgent của user Owner, kèm watcher `vn.gogo.agentic.serve-watch`
(GoGo-Agentic `docs/SERVE-LAUNCHD.md`). `bootout` chỉ gỡ job khỏi phiên hiện tại. Plist vẫn nằm
trong `~/Library/LaunchAgents`, nên khi Owner đăng nhập lại job sẽ tự chạy nếu chưa `disable`.

1. Trên máy đang chạy V1 (user Owner), tắt hẳn watcher rồi worker. Xác minh trước khi đi tiếp:

   ```sh
   d="gui/$(id -u)"
   launchctl disable "$d/vn.gogo.agentic.serve-watch"
   launchctl disable "$d/vn.gogo.agentic.serve"
   launchctl bootout "$d/vn.gogo.agentic.serve-watch" 2>/dev/null || true
   launchctl bootout "$d/vn.gogo.agentic.serve" 2>/dev/null || true
   launchctl print-disabled "$d" | grep -E '"vn\.gogo\.agentic\.serve(-watch)?" => (disabled|true)'   # phải đủ 2 dòng
   launchctl print "$d/vn.gogo.agentic.serve" >/dev/null 2>&1 && echo 'V1 VẪN ĐANG NẠP'
   ps -axo pid,command | grep -F 'gogo-agentic.js telegram serve' | grep -v grep   # phải rỗng
   ```

   Kiểm thêm là không còn `telegram serve` chạy tay ở checkout khác. Lock của V1 chỉ tính theo
   từng worktree.
2. Trên mini, nạp V2 khi gate còn đóng rồi chờ một kết quả `gate_closed` mới:

   ```sh
   gate closed
   t=$(date -u +%s)
   sudo launchctl enable system/vn.gogo.g5.telegram
   sudo launchctl bootstrap system /Library/LaunchDaemons/vn.gogo.g5.telegram.plist 2>/dev/null \
     || sudo launchctl kickstart system/vn.gogo.g5.telegram
   tg wait-closed "$t"
   ```

   `bootstrap` báo lỗi khi job đã nạp sẵn. Khi đó `kickstart` (không có `-k`) chạy một lượt mới.
3. Đối chiếu binding, topic và ACL theo runbook bước 1. Mở gate, rồi chờ một lượt poll **xong**
   sau thời điểm mở:

   ```sh
   gate open
   t=$(date -u +%s)
   sudo launchctl kickstart system/vn.gogo.g5.telegram
   tg wait-ready "$t"
   ```

   Lượt đầu xong sau một long poll đầy đủ (tới 30 giây). Không dùng `kickstart -k`. Nếu health báo
   `owner_reset` với `telegram_poll_conflict` thì vẫn còn consumer khác hoặc webhook: chạy
   `gate closed`, rồi quay lại bước 1.

## Quay lại V1 (rollback)

1. Trên mini, đóng gate và ghi mốc thời gian:

   ```sh
   gate closed
   t=$(date -u +%s)
   ```

2. Chờ một kết quả `gate_closed` mới hơn mốc đó. Dòng cũ từ trước khi mở gate không được tính:

   ```sh
   tg wait-closed "$t"
   ```

   Lượt đang long poll dừng sau khi request hiện tại trả về, tối đa khoảng 30 giây. Supervisor chỉ
   ghi kết quả sau khi process node đã thoát. Lock theo bot là session lock của PostgreSQL, nên nó
   được nhả khi connection của process đó đóng. Các lần chạy sau đều dừng ở gate trước khi đọc
   token hay mở PG. Nếu hàm báo `TIMEOUT` thì **dừng ở đây**, chưa `bootout`. Xem health và
   `sudo launchctl print system/vn.gogo.g5.telegram` trước.

3. Dừng service và giữ nó tắt qua các lần khởi động lại máy:

   ```sh
   sudo launchctl bootout system/vn.gogo.g5.telegram
   sudo launchctl disable system/vn.gogo.g5.telegram
   sudo launchctl print system/vn.gogo.g5.telegram >/dev/null 2>&1 && echo 'V2 VẪN ĐANG NẠP'
   sudo launchctl print-disabled system | grep -F '"vn.gogo.g5.telegram"'   # phải là disabled/true
   ```

4. Đọc lại poll state, cursor và disposition trong PG theo runbook bước 4. Lane phải ở `ready`.
   Nếu còn `open` hoặc `conflict` thì **dừng**, đối soát xong mới giao bot. `gate_closed` chỉ chứng
   minh preload thấy gate đóng. Preload dừng trước khi đọc PG, nên một lane đã latch từ lần mất
   mạng trước vẫn có thể còn `open`.
5. Trên máy V1 (user Owner), bật lại rồi nạp worker trước, watcher sau:

   ```sh
   d="gui/$(id -u)"
   launchctl enable "$d/vn.gogo.agentic.serve"
   launchctl enable "$d/vn.gogo.agentic.serve-watch"
   launchctl bootstrap "$d" "$HOME/Library/LaunchAgents/vn.gogo.agentic.serve.plist"
   launchctl bootstrap "$d" "$HOME/Library/LaunchAgents/vn.gogo.agentic.serve-watch.plist"
   ```

Lưu output health, `launchctl print`/`print-disabled` và readback PG của cả hai chiều làm bằng
chứng handover. Muốn bật lại V2 thì làm lại từ bước 1 của mục "Chuyển bot V1 → V2".

## Ngoài phạm vi thay đổi này

Issue #357 còn ba việc chưa làm ở đây: metric/alert (poll lag, `delivery_unknown`, 409, gate
state), job dọn feedback sau 30 ngày, và preflight tự động chứng minh V1 đã dừng.
