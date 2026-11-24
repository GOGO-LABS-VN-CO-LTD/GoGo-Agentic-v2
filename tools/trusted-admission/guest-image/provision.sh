#!/usr/bin/env bash
# GOGO-82 PR 3: runs once as root inside the build VM (cloud-init runcmd), from the read-only payload disk
# that build.sh verified. Provisions exactly design §2 step 2, writes evidence to the output disk, powers off.
set -euo pipefail
umask 022
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
payload=/run/payload
stage=/run/gogo-out
out=/dev/disk/by-id/virtio-gogo-out
uid=1000
user=admission
mkdir -p "$stage"
echo failed > "$stage/status"
exec > >(tee -a "$stage/provision.log") 2>&1

finish() {
  local code=$?
  trap - EXIT
  set +e
  [[ $code -eq 0 ]] || echo "provision failed with exit $code at line ${failed_line:-unknown}" > "$stage/status"
  sync
  tar -C "$stage" -cf "$out" .
  sync
  systemctl poweroff --no-block
}
trap 'failed_line=$LINENO' ERR
trap finish EXIT

as_user() {
  runuser -u "$user" -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="/home/$user" XDG_RUNTIME_DIR="/run/user/$uid" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" DOCKER_HOST="unix:///run/user/$uid/docker.sock" "$@"
}
wait_for() { local _; for _ in $(seq 1 "$1"); do if eval "$2"; then return 0; fi; sleep 1; done; echo "timed out: $2"; return 1; }
installed_names() { dpkg-query -W -f '${db:Status-Abbrev}|${Package}\n' | awk -F'|' '$1 ~ /^ii/ { print $2 }' | LC_ALL=C sort; }
# BEGIN kernel-checks (GOGO-82 A6: only the locked kernel may remain; tests run this block against a fake root)
kernel_root=${kernel_root:-}
kernel_family() {
  dpkg-query -W -f '${db:Status-Abbrev}|${Package}|${Version}\n' | awk -F'|' '$1 ~ /^ii/ &&
    $2 ~ /^linux-(image|modules|headers|tools|cloud-tools)(-|$)|^linux-(virtual|generic)$/ { print $2 "=" $3 }' | LC_ALL=C sort
}
kernel_check() {
  local want got f dirs entries
  want=$(printf 'linux-image-%s=%s\nlinux-modules-%s=%s\n' "$KERNEL_ABI" "$KERNEL_VERSION" "$KERNEL_ABI" "$KERNEL_VERSION" | LC_ALL=C sort)
  got=$(kernel_family) || return 1
  if [ "$got" != "$want" ]; then echo "kernel packages are not exactly the pin: $got"; return 1; fi
  for f in "$kernel_root"/boot/vmlinuz-* "$kernel_root"/boot/initrd.img-* "$kernel_root"/boot/System.map-* "$kernel_root"/boot/config-*; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    case "$f" in *-"$KERNEL_ABI") ;; *) echo "boot file of another kernel: ${f##*/}"; return 1 ;; esac
  done
  if [ ! -f "$kernel_root/boot/vmlinuz-$KERNEL_ABI" ] || [ ! -f "$kernel_root/boot/initrd.img-$KERNEL_ABI" ]; then
    echo 'pinned kernel or its initrd is missing in /boot'; return 1
  fi
  dirs=$(ls -1 "$kernel_root/lib/modules") || return 1
  if [ "$dirs" != "$KERNEL_ABI" ]; then echo "module trees: $dirs"; return 1; fi
  entries=$(grep -o 'vmlinuz-[^ ]*' "$kernel_root/boot/grub/grub.cfg" | LC_ALL=C sort -u) || { echo 'grub.cfg names no kernel'; return 1; }
  if [ "$entries" != "vmlinuz-$KERNEL_ABI" ]; then echo "grub.cfg kernels: $entries"; return 1; fi
}
kernel_removed_check() {
  local removed want
  removed=$(LC_ALL=C comm -23 "$1" "$2") || return 1
  want=$(printf '%s\n' "${KERNEL_PURGE[@]}" | LC_ALL=C sort)
  if [ "$removed" != "$want" ]; then echo "removed packages differ from kernel.purge: $removed"; return 1; fi
}
# END kernel-checks
# Shell-quoted values written by build.sh from the schema-checked lock (lock.ts).
# shellcheck source=/dev/null
source "$payload/lock.env"

echo '== apt sources: snapshot only'
rm -f /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources
: > /etc/apt/sources.list
{
  echo 'Types: deb'
  echo "URIs: $APT_URI"
  echo "Suites: ${APT_SUITES[*]}"
  echo "Components: ${APT_COMPONENTS[*]}"
  echo 'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg'
} > /etc/apt/sources.list.d/ubuntu.sources
systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service || true
apt=(apt-get -o DPkg::Lock::Timeout=600 -o Acquire::Retries=3 -y --no-install-recommends)
"${apt[@]}" update

echo '== packages'
(cd "$payload/debs" && sha256sum --strict -c debs.sha256)
mapfile -t debs < <(find "$payload/debs" -name '*.deb' | sort)
"${apt[@]}" install "${APT_PACKAGES[@]}" "${debs[@]}"
"${apt[@]}" purge --auto-remove "${APT_REMOVE[@]}"
# Rootless only: the root daemon installed by docker-ce never runs in the guest.
systemctl disable --now docker.service docker.socket containerd.service

echo '== kernel (exact pin from the snapshot; the cloud image kernel is purged after the last module-loading step)'
"${apt[@]}" install "linux-image-$KERNEL_ABI=$KERNEL_VERSION" "linux-modules-$KERNEL_ABI=$KERNEL_VERSION"

echo '== node'
node_version=${NODE_VERSION:?}
tar -xJf "$payload/node.tar.xz" -C /usr/local --strip-components=1 --no-same-owner \
  "node-$node_version-linux-x64/bin" "node-$node_version-linux-x64/lib" "node-$node_version-linux-x64/include"
test "$(/usr/local/bin/node -v)" = "$node_version"
test "$(/usr/local/bin/npm -v)" = "$NPM_VERSION"

echo '== admission user (uid 1000, no sudo, not in dialout/tty)'
if getent passwd "$uid" >/dev/null || getent passwd ubuntu >/dev/null; then echo 'uid 1000 or the cloud user already exists'; exit 1; fi
useradd --uid "$uid" --user-group --create-home --shell /bin/bash "$user"
passwd -l "$user"
test "$(id -nG "$user")" = "$user"
grep -q "^$user:" /etc/subuid
grep -q "^$user:" /etc/subgid
loginctl enable-linger "$user"
install -D -m 0644 "$payload/delegate.conf" /etc/systemd/system/user@.service.d/delegate.conf
systemctl daemon-reload
systemctl restart "user@$uid.service"
wait_for 60 "[[ -S /run/user/$uid/bus ]]"

echo '== rootless docker user service'
as_user dockerd-rootless-setuptool.sh install
wait_for 120 "[[ -S /run/user/$uid/docker.sock ]]"
info=$(as_user docker info --format '{{.CgroupVersion}}|{{.CgroupDriver}}|{{json .SecurityOptions}}')
echo "docker info: $info"
[[ $info == 2\|systemd\|*rootless* ]]
controllers=$(cat "/sys/fs/cgroup/user.slice/user-$uid.slice/user@$uid.service/cgroup.controllers")
for controller in cpu cpuset io memory pids; do [[ " $controllers " == *" $controller "* ]]; done
as_user docker buildx version

echo '== test images by repo:tag@index-digest (pull keeps RepoDigests)'
while read -r ref amd64; do
  as_user docker pull --quiet --platform linux/amd64 "$ref"
  repo=${ref%%:*}
  as_user docker image inspect --format '{{join .RepoDigests " "}}' "$ref" | tr ' ' '\n' | grep -Fx "$repo@${ref##*@}" >/dev/null
  # --raw preserves the index bytes, including whitespace, so its digest binds the platform lookup.
  as_user docker buildx imagetools inspect --raw "$ref" | node -e '
    const [ref, expected] = process.argv.slice(1);
    const raw = require("node:fs").readFileSync(0);
    const digest = require("node:crypto").createHash("sha256").update(raw).digest("hex");
    if (!ref.endsWith("@sha256:" + digest)) throw new Error("Image index digest mismatch for " + ref);

    const index = JSON.parse(raw);
    const indexTypes = ["application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"];
    const manifestTypes = ["application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"];
    if (index.schemaVersion !== 2 || !Array.isArray(index.manifests) ||
        (index.mediaType !== undefined && !indexTypes.includes(index.mediaType))) {
      throw new Error("Expected image index for " + ref);
    }
    const matches = index.manifests.filter(d => d.platform?.os === "linux" && d.platform?.architecture === "amd64");
    if (matches.length !== 1 || !manifestTypes.includes(matches[0].mediaType) || matches[0].digest !== expected) {
      throw new Error("Expected a unique linux/amd64 manifest " + expected + " for " + ref);
    }
  ' "$ref" "$amd64"
  echo "$ref linux/amd64 $amd64" >> "$stage/images-verified.txt"
done < "$payload/images.txt"

echo '== npm cache (registry only, no scripts)'
registry=$NPM_REGISTRY
# npm ci --ignore-scripts may write only its cache: record every path in the home outside ~/.npm and
# require the same set afterwards.
home_paths() {
  find "/home/$user" -mindepth 1 -path "/home/$user/.npm" -prune -o -print | LC_ALL=C sort
}
home_paths > /run/home-before.txt
for dir in "$payload"/npm/*/; do
  work=$(mktemp -d "/home/$user/npm-build.XXXXXX")
  cp "$dir/package.json" "$dir/package-lock.json" "$work/"
  chown -R "$user:$user" "$work"
  # build.sh already refused such lockfiles (lock.ts registryFindings); repeat it where npm runs.
  /usr/local/bin/node -e '
    const [file, registry] = process.argv.slice(1);
    const lock = JSON.parse(require("node:fs").readFileSync(file, "utf8"));
    const canonical = path => path.startsWith("node_modules/") && !path.includes("\\") && !path.includes("\0") &&
      path.split("/").every(part => part !== "" && part !== "." && part !== "..");
    const bad = Object.entries(lock.packages).filter(([path, entry]) => path !== "" && (!canonical(path) ||
      !(entry.inBundle && !entry.resolved) && (entry.link || !String(entry.resolved).startsWith(registry) || !String(entry.integrity).startsWith("sha512-"))));
    if (lock.lockfileVersion !== 3 || bad.length) { console.error("lockfile resolves outside", registry, bad.slice(0, 5)); process.exit(1); }
  ' "$work/package-lock.json" "$registry"
  (cd "$work" && as_user npm ci --ignore-scripts --no-audit --no-fund --registry="$registry" >/dev/null)
  rm -rf "$work/node_modules"
  # The guest runs npm ci --offline; prove this cache already satisfies it.
  (cd "$work" && as_user npm ci --offline --ignore-scripts --no-audit --no-fund >/dev/null)
  rm -rf "$work"
done
home_paths > /run/home-after.txt
if ! diff /run/home-before.txt /run/home-after.txt; then echo 'npm wrote outside ~/.npm in the admission home'; exit 1; fi
rm -f /run/home-before.txt /run/home-after.txt
rm -rf "/home/$user/.npm/_logs" "/home/$user/.npm/_update-notifier-last-checked"

echo '== supervisor + serial port'
install -m 0644 "$payload/admission-supervisor.service" /etc/systemd/system/admission-supervisor.service
install -m 0644 "$payload/99-admission-ttyS1.rules" /etc/udev/rules.d/99-admission-ttyS1.rules
systemctl daemon-reload
systemctl enable admission-supervisor.service

echo '== replaced kernel: purge exactly kernel.purge (never --auto-remove), then only the pin can boot'
installed_names > /run/packages-before.txt
# linux-check-removal lets the running build kernel go without a prompt because DEBIAN_FRONTEND=noninteractive.
"${apt[@]}" purge "${KERNEL_PURGE[@]}"
installed_names > /run/packages-after.txt
kernel_removed_check /run/packages-before.txt /run/packages-after.txt
rm -f /run/packages-before.txt /run/packages-after.txt
kernel_check

echo '== versions'
{
  echo "kernel $KERNEL_ABI boot (linux-image-$KERNEL_ABI=$(dpkg-query -W -f '${Version}' "linux-image-$KERNEL_ABI"))"
  echo "build-vm-kernel $(uname -r)"
  echo "node $(/usr/local/bin/node -v) npm $(/usr/local/bin/npm -v)"
  as_user docker version --format 'docker {{.Server.Version}} {{.Client.Version}}'
  dpkg-query -W -f '${Package}=${Version}\n'
} > "$stage/versions.txt"

echo '== disable cloud-init, wipe ids, keys, logs'
as_user systemctl --user stop docker.service
touch /etc/cloud/cloud-init.disabled
cloud-init clean --logs --seed
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id /var/lib/systemd/random-seed /etc/ssh/ssh_host_*
rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/apt/archives/*.deb /root/.cache "/home/$user/.cache"
rm -rf /tmp/* /var/tmp/* /root/.bash_history "/home/$user/.bash_history"

echo '== rootfs SBOM'
XDG_CACHE_HOME=/run/syft-cache "$payload/syft" scan dir:/ --source-name admission-guest-rootfs \
  --exclude './proc/**' --exclude './sys/**' --exclude './dev/**' --exclude './run/**' --exclude './tmp/**' \
  --exclude "./home/$user/.local/share/docker/**" \
  -o "spdx-json=$stage/rootfs.spdx.json"
rm -rf /run/syft-cache

journalctl --rotate
journalctl --vacuum-time=1s
rm -rf /var/log/journal/*
find /var/log -type f -exec truncate -s 0 {} +
fstrim -av
echo ok > "$stage/status"
