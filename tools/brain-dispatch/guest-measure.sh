#!/usr/bin/env bash
# #143-a stage 2: runs once as root after the reboot into the pinned kernel (systemd oneshot).
# Checks the kernel tuple, cuts every network link, builds the probe on this kernel's BTF, runs the natural
# window measurement and frames the result on ttyS1:  WINDOW-BEGIN, one JSON object per line, WINDOW-END ok|fail.
set -euo pipefail
umask 022
export LC_ALL=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
state=/var/lib/window
exec 3>/dev/ttyS1
step=start
done_line() {
  local code=$?
  trap - EXIT
  set +e
  if (( code == 0 )); then echo 'WINDOW-END ok' >&3; else
    printf '{"kind":"error","stage":"measure","step":"%s","exit":%d}\nWINDOW-END fail\n' "$step" "$code" >&3
  fi
  systemctl disable window-measure.service >/dev/null 2>&1
  systemctl poweroff --no-block
}
trap done_line EXIT
echo 'WINDOW-BEGIN' >&3
# shellcheck source=/dev/null
source "$state/lock.env"

step=release
[[ "$(uname -r)" == "$KERNEL_ABI" ]]

# The measurement must not depend on, or be reachable over, any network: only loopback stays up.
step=network
for link in /sys/class/net/*; do
  name=${link##*/}
  [[ "$name" == lo ]] || ip link set dev "$name" down
done
up=$(ip -o link show up | awk -F': ' '{print $2}' | grep -vx lo || true)
[[ -z "$up" ]]

step=tuple
build_id=$(python3 - <<'PY'
import struct
data = open('/sys/kernel/notes', 'rb').read()
i = 0
while i + 12 <= len(data):
    namesz, descsz, kind = struct.unpack_from('<III', data, i)
    i += 12
    name = data[i:i + namesz]; i += (namesz + 3) & ~3
    desc = data[i:i + descsz]; i += (descsz + 3) & ~3
    if kind == 3 and name.rstrip(b'\0') == b'GNU':
        print(desc.hex()); break
PY
)
sha() { sha256sum "$1" | cut -d' ' -f1; }
system_map=$(sha "/boot/System.map-$KERNEL_ABI")
config=$(sha "/boot/config-$KERNEL_ABI")
btf=$(sha /sys/kernel/btf/vmlinux)
push_symbols=$(grep -cE ' tcp_bpf_push$' /proc/kallsyms || true)
clone_symbols=$(grep -cE ' tcp_bpf_push[.]' /proc/kallsyms || true)
archives=$(python3 -c 'import json,sys; print(json.dumps([dict(zip(("package","version","sha256"),l.split())) for l in sys.stdin if l.strip()]))' < "$state/archives.txt")
printf '{"kind":"tuple","release":"%s","build_id":"%s","system_map_sha256":"%s","config_sha256":"%s","btf_sha256":"%s","tcp_bpf_push_symbols":%d,"tcp_bpf_push_clones":%d,"clock":"CLOCK_MONOTONIC","network":"loopback-only","archives":%s}\n' \
  "$(uname -r)" "$build_id" "$system_map" "$config" "$btf" "$push_symbols" "$clone_symbols" "$archives" >&3

step=build
cd /opt/window
make -s >/dev/null 2>&1

step=measure
./window window.bpf.o "$MEASURE_CALIBRATE" "$MEASURE_SWEEP" "$MEASURE_SEED" >&3
