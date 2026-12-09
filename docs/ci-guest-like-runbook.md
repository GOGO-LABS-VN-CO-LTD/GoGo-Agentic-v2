# Runbook Owner cho CI Guest-like

Lane #284 bắt đầu nghiệm thu sau khi PR #286 đưa workflow và harness vào `develop` được bảo vệ. Sự kiện `pull_request_target` đọc workflow từ base và lấy harness theo `github.sha`, commit ở đỉnh nhánh base tại thời điểm sự kiện. Gắn nhãn hoặc chạy lại CI trên #286 trước merge chưa kích hoạt được lane mới.

## 1. Duyệt hoặc đổi image

Hai tag dưới đây là ứng viên. Khi thêm hoặc đổi pin, chạy preflight cho đúng digest trên máy Linux amd64 dùng Docker. Nếu bước nào lỗi, dừng duyệt và ghi lại lỗi.

```bash
set -euo pipefail
test "$(uname -m)" = x86_64
daemon_tag=docker:29.10.0-dind-rootless
runtime_tag=node:22.22.2-bookworm
daemon_digest=$(crane digest --platform linux/amd64 "$daemon_tag")
runtime_digest=$(crane digest --platform linux/amd64 "$runtime_tag")
[[ "$daemon_digest" =~ ^sha256:[a-f0-9]{64}$ && "$runtime_digest" =~ ^sha256:[a-f0-9]{64}$ ]]
daemon_ref="$daemon_tag@$daemon_digest"
runtime_ref="$runtime_tag@$runtime_digest"

(
  daemon_id=$(docker run --detach --rm --platform linux/amd64 --privileged \
    --user 1000:1000 --tmpfs /ci-docker:mode=0700,uid=1000,gid=1000 \
    -e XDG_RUNTIME_DIR=/ci-docker "$daemon_ref" dockerd --host unix:///ci-docker/docker.sock)
  trap 'docker rm -f "$daemon_id" >/dev/null 2>&1 || true' EXIT
  docker exec "$daemon_id" sh -ec '
    test "$(id -u):$(id -g)" = 1000:1000
    test -x /usr/local/bin/docker
    test -x /usr/local/libexec/docker/cli-plugins/docker-buildx
    docker buildx version
    export DOCKER_HOST=unix:///ci-docker/docker.sock
    for i in $(seq 1 30); do docker info >/dev/null 2>&1 && break; sleep 1; done
    docker info --format "{{range .SecurityOptions}}{{println .}}{{end}}" |
      grep -x -e rootless -e name=rootless
  '
)
docker run --rm --platform linux/amd64 --network none --read-only \
  --user 1000:1000 --entrypoint sh "$runtime_ref" -ec '
    node -v
    npm -v
    test "$(node -v)" = v22.22.2
    test "$(npm -v)" = 10.9.7
    for tool in git bash openssl; do command -v "$tool"; done
    if command -v unzip; then echo "unzip=present"; else echo "unzip=absent"; fi
  '
printf 'CI_GUEST_LIKE_DAEMON_IMAGE=%s\nCI_GUEST_LIKE_RUNTIME_IMAGE=%s\n' "$daemon_ref" "$runtime_ref"
```

Lưu hai ref và kết quả preflight, gồm `unzip=present` hoặc `unzip=absent`. Sau khi duyệt, cập nhật tại **Settings → Secrets and variables → Actions → Variables → Repository variables**. Lưu nguyên `IMAGE:TAG@sha256:…` từ output vào đúng biến. Khi đổi pin, ghi lại cặp ref cũ.

## 2. Tính hash và dispatch

Đọc lại hai ref đã lưu. Hash SHA-256 tính trên đúng hai dòng, **runtime trước, daemon sau**, mỗi dòng kết thúc bằng một ký tự LF (`\n`), kể cả dòng cuối.

```bash
set -euo pipefail
repo=GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2
runtime_ref=$(gh variable get CI_GUEST_LIKE_RUNTIME_IMAGE -R "$repo" --json value --jq .value)
daemon_ref=$(gh variable get CI_GUEST_LIKE_DAEMON_IMAGE -R "$repo" --json value --jq .value)
pins=$(printf '%s\n' "$runtime_ref" "$daemon_ref" | openssl dgst -sha256 -r | cut -d' ' -f1)

candidate_sha='<SHA đầy đủ của commit cần chạy>'
trusted_sha='<SHA đầy đủ của commit trên develop chứa harness đã duyệt>'
gh workflow run ci-guest-like.yml -R "$repo" --ref develop \
  -f candidate_sha="$candidate_sha" -f trusted_sha="$trusted_sha" -f image_pins_sha256="$pins"
```

Dùng SHA đầy đủ 40 ký tự. `trusted_sha` phải nằm trên lịch sử first-parent của `develop` và chứa harness, policy và input lock đã duyệt. Chạy từng SHA đỏ/xanh từ nhánh fixture qua cùng lệnh, giữ nguyên `trusted_sha`, hai repo variable và `pins` trong cả loạt. [Workflow dispatch qua CI](../.github/workflows/ci.yml) · [Workflow Guest-like](../.github/workflows/ci-guest-like.yml)

Khi dispatch với `trusted_sha` trước thay đổi tách matrix của PR #333, harness cũ chạy toàn bộ roster trong job `guest-like (containers)`. Bảy job VM vẫn báo xanh vì thoát thành công trước khi chạy slot. Đọc kết quả từ một dòng `<slot> PASS` cho mỗi slot trong policy ở `trusted_sha`, không đếm số job xanh.

## 3. Nghiệm thu trên Blacksmith

Với mỗi cặp, lưu URL run, SHA đỏ/xanh, slot và dòng log chứng minh lỗi hoặc kết quả. Đối chiếu `image_pins_sha256` và dòng `candidate=… protected=…`. Cả hai run phải qua `npm ci --offline` và tới caller thật. Slot bị skip, cache miss hoặc lỗi chuẩn bị môi trường khiến caller chưa chạy đều để ca ở trạng thái chưa đạt.

| Ca | Đỏ đúng lỗi | Xanh sau sửa |
| --- | --- | --- |
| #259 | Docker build thật thất bại tại `apk add --no-cache postgresql17-client` khi offline. | Cùng caller hoàn thành với input đã pin và preload. |
| #243 | Với ZIP hợp lệ, `spawn unzip -Z1` báo `ENOENT`. Nếu preflight thấy có `unzip`, ghi kết quả và giữ ca mở. | Caller đọc đúng entry từ cùng ZIP. |
| #277 | `npm run release:goal` trả 0, `postrelease:goal` bị bỏ qua và đọc artifact báo `ENOENT` trong thư mục tạm sạch. | Build tường minh và caller đọc được artifact vừa tạo. |
| #215 | Git chạy với UID 1000, từ chối `git clone --local` từ checkout thuộc root vào thư mục tạm ghi được vì ownership. | Caller tạo repo tạm thuộc UID 1000 và tạo linked worktree thành công. |

Chốt bằng một run trên SHA cần nghiệm thu có đủ **12/12 slot PASS**. Với harness đã tách matrix, đếm năm dòng PASS trong job `containers` và một dòng PASS kèm receipt đúng candidate SHA trong mỗi job VM (PostgreSQL A/B/C, Temporal lifecycle, Temporal pilot, launcher, G5 stop). Sau đó gắn nhãn `ci:integration` cho một draft PR thật có base `develop` đã nhận lane. Lưu URL của run **CI Guest-like** do `pull_request_target` kích hoạt và kiểm tra cả tám job `guest-like (<group>)` thực thi với đúng SHA head của draft, SHA base và hash pin đã duyệt.
