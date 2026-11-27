#!/usr/bin/env bash
# #143-a stage 1: runs once as root in the disposable stock-Noble guest (cloud-init runcmd), from the seed ISO,
# during the only boot that has a network link. Downloads the pinned kernel and the toolchain from the apt
# snapshot WITHOUT installing them, checks every archive against the Owner-approved inventory, and only then
# installs offline and powers off. The host boots the same disk again with no network for stage 2.
# ttyS1 frame: WINDOW-BEGIN, records, then WINDOW-END prepared | inventory | fail.
set -euo pipefail
umask 022
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
seed=/run/window-seed
state=/var/lib/window
mkdir -p "$seed" "$state"
mountpoint -q "$seed" || mount -o ro /dev/sr0 "$seed"
exec 3>/dev/ttyS1
echo 'WINDOW-BEGIN' >&3
step=start
end=fail
finish() {
  local code=$?
  trap - EXIT
  set +e
  if (( code != 0 )); then
    printf '{"kind":"error","stage":"prepare","step":"%s","exit":%d}\n' "$step" "$code" >&3
    end=fail
  fi
  echo "WINDOW-END $end" >&3
  sync
  systemctl poweroff --no-block
}
trap finish EXIT

# Shell-quoted values written by the host from the approved manifest.
# shellcheck source=/dev/null
source "$seed/lock.env"

step=apt-sources
rm -f /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources
: > /etc/apt/sources.list
printf 'Types: deb\nURIs: %s\nSuites: %s\nComponents: main universe\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n' \
  "$APT_URI" "noble noble-updates noble-security" > /etc/apt/sources.list.d/ubuntu.sources
systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service || true
archives=/var/cache/apt/archives/window
mkdir -m 0755 -p "$archives"
apt=(apt-get -o DPkg::Lock::Timeout=600 -o Acquire::Retries=3 -o "Dir::Cache::archives=$archives"
  -o APT::Keep-Downloaded-Packages=true -y --no-install-recommends)
packages=("linux-image-$KERNEL_ABI=$KERNEL_VERSION" "linux-modules-$KERNEL_ABI=$KERNEL_VERSION" "linux-tools-$KERNEL_ABI"
  "${APT_PACKAGES[@]}")
"${apt[@]}" update

step=kernel-index
for pin in "linux-image-$KERNEL_ABI=$KERNEL_VERSION:$KERNEL_IMAGE_SHA256" "linux-modules-$KERNEL_ABI=$KERNEL_VERSION:$KERNEL_MODULES_SHA256"; do
  shas=$(apt-cache show "${pin%%:*}" | awk '$1 == "SHA256:" { print $2 }' | LC_ALL=C sort -u)
  [[ "$shas" == "${pin##*:}" ]]
done

# Download only: no maintainer script runs before the archives are checked.
step=download
"${apt[@]}" install --download-only "${packages[@]}"
step=kernel-archives
(cd "$archives" && printf '%s  %s\n' \
  "$KERNEL_IMAGE_SHA256" "linux-image-${KERNEL_ABI}_${KERNEL_VERSION}_amd64.deb" \
  "$KERNEL_MODULES_SHA256" "linux-modules-${KERNEL_ABI}_${KERNEL_VERSION}_amd64.deb" | sha256sum -c - >/dev/null)

step=inventory
(cd "$archives" && for deb in *.deb; do
  printf '%s %s %s\n' "$(dpkg-deb -f "$deb" Package)" "$(dpkg-deb -f "$deb" Version)" "$(sha256sum "$deb" | cut -d' ' -f1)"
done) | LC_ALL=C sort > "$state/archives.txt"
if [[ ! -s "$seed/archives.lock" ]]; then
  # Inventory mode: report what would be installed and stop. Nothing was installed.
  python3 -c 'import json,sys; print(json.dumps({"kind":"inventory","archives":[dict(zip(("package","version","sha256"),l.split())) for l in sys.stdin if l.strip()]}))' \
    < "$state/archives.txt" >&3
  end=inventory
  exit 0
fi
step=inventory-lock
diff -q "$seed/archives.lock" "$state/archives.txt" >/dev/null

step=install
"${apt[@]}" install --no-download "${packages[@]}"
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
end=prepared
