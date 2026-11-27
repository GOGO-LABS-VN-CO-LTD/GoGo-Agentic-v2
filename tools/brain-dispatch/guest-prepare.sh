#!/usr/bin/env bash
# #143-a stage 1: runs once as root in the disposable stock-Noble guest (cloud-init runcmd), from the seed ISO.
# Installs the pinned kernel and the measurement toolchain from the apt snapshot, records every archive it
# installed, schedules stage 2 and reboots into the pinned kernel. Any failure reports on ttyS1 and powers off.
set -euo pipefail
umask 022
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
seed=/run/window-seed
state=/var/lib/window
mkdir -p "$seed" "$state"
mountpoint -q "$seed" || mount -o ro /dev/sr0 "$seed"
exec 3>/dev/ttyS1
step=start
fail() {
  local code=$?
  trap - EXIT
  set +e
  if (( code != 0 )); then printf '{"kind":"error","stage":"prepare","step":"%s","exit":%d}\nWINDOW-END fail\n' "$step" "$code" >&3; fi
  if (( code != 0 )); then systemctl poweroff --no-block; fi
}
trap fail EXIT

# Shell-quoted values written by the host from the approved manifest.
# shellcheck source=/dev/null
source "$seed/lock.env"

step=apt-sources
rm -f /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources
: > /etc/apt/sources.list
printf 'Types: deb\nURIs: %s\nSuites: %s\nComponents: main universe\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n' \
  "$APT_URI" "noble noble-updates noble-security" > /etc/apt/sources.list.d/ubuntu.sources
systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service || true
apt=(apt-get -o DPkg::Lock::Timeout=600 -o Acquire::Retries=3 -y --no-install-recommends)
"${apt[@]}" update

# The snapshot index is signed and immutable; apt checks every archive against it. The pinned kernel is also
# checked against the sha256 recorded in the manifest, before and after download.
step=kernel-index
for pin in "linux-image-$KERNEL_ABI=$KERNEL_VERSION:$KERNEL_IMAGE_SHA256" "linux-modules-$KERNEL_ABI=$KERNEL_VERSION:$KERNEL_MODULES_SHA256"; do
  shas=$(apt-cache show "${pin%%:*}" | awk '$1 == "SHA256:" { print $2 }' | LC_ALL=C sort -u)
  [[ "$shas" == "${pin##*:}" ]]
done

step=install
archives=/var/cache/apt/archives/window
mkdir -m 0755 "$archives"
"${apt[@]}" -o "Dir::Cache::archives=$archives" -o APT::Keep-Downloaded-Packages=true install \
  "linux-image-$KERNEL_ABI=$KERNEL_VERSION" "linux-modules-$KERNEL_ABI=$KERNEL_VERSION" \
  "linux-tools-$KERNEL_ABI" "${APT_PACKAGES[@]}"

step=kernel-archives
(cd "$archives" && printf '%s  %s\n' \
  "$KERNEL_IMAGE_SHA256" "linux-image-${KERNEL_ABI}_${KERNEL_VERSION}_amd64.deb" \
  "$KERNEL_MODULES_SHA256" "linux-modules-${KERNEL_ABI}_${KERNEL_VERSION}_amd64.deb" | sha256sum -c - >/dev/null)

# Every archive this install fetched, as name, version and sha256: the toolchain inventory the Owner approves.
step=inventory
(cd "$archives" && for deb in *.deb; do
  printf '%s %s %s\n' "$(dpkg-deb -f "$deb" Package)" "$(dpkg-deb -f "$deb" Version)" "$(sha256sum "$deb" | cut -d' ' -f1)"
done) | LC_ALL=C sort > "$state/archives.txt"
if [[ -s "$seed/archives.lock" ]]; then
  step=inventory-lock
  diff -u "$seed/archives.lock" "$state/archives.txt" >/dev/null
fi
rm -rf "$archives"

step=grub
# The pinned kernel is the newest installed, so GRUB's first entry boots it; stage 2 refuses any other release.
first=$(grep -m1 -oE '^[[:space:]]*linux[[:space:]]+[^[:space:]]*vmlinuz-[^[:space:]]+' /boot/grub/grub.cfg | grep -o 'vmlinuz-.*')
[[ "$first" == "vmlinuz-$KERNEL_ABI" ]]

step=stage2
cp -r "$seed/window" /opt/window
cp "$seed/guest-measure.sh" /usr/local/sbin/window-measure
chmod 0755 /usr/local/sbin/window-measure
cp "$seed/lock.env" "$state/lock.env"
cat > /etc/systemd/system/window-measure.service <<'UNIT'
[Unit]
Description=#143-a window measurement
After=local-fs.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/window-measure
StandardOutput=journal
[Install]
WantedBy=multi-user.target
UNIT
systemctl enable window-measure.service >/dev/null 2>&1
printf '{"kind":"stage","stage":"prepare","status":"ok"}\n' >&3
trap - EXIT
systemctl reboot
