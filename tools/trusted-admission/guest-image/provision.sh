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
# BEGIN kernel-checks (GOGO-82 A6: only the locked kernel may remain; tests run this block against a fake root)
# Transaction deltas count fully installed packages, including holds. The final kernel inventory also counts residues.
kernel_root=${kernel_root:-}
installed_names() { dpkg-query -W -f '${db:Status-Status}|${Package}\n' | awk -F'|' '$1 == "installed" { print $2 }' | LC_ALL=C sort; }
kernel_family() {
  dpkg-query -W -f '${db:Status-Status}|${Package}|${Version}\n' | awk -F'|' '$1 != "not-installed" &&
    $2 ~ /^linux-(image|modules|headers|tools|cloud-tools)(-|$)|^linux-(virtual|generic)$/ { print $1 "|" $2 "=" $3 }' | LC_ALL=C sort
}
# The package the snapshot offers for <name>=<version> must carry the sha256 recorded in the lock.
kernel_sha_check() {
  local shas
  shas=$(apt-cache show "$1" | awk '$1 == "SHA256:" { print $2 }' | LC_ALL=C sort -u) || return 1
  if [ "$shas" != "$2" ]; then echo "snapshot sha256 of $1 is not the locked one: $shas"; return 1; fi
}
# Added and removed package names between two installed_names lists must be exactly the given (sorted) sets.
kernel_delta_check() {
  local added removed
  added=$(LC_ALL=C comm -13 "$1" "$2") || return 1
  removed=$(LC_ALL=C comm -23 "$1" "$2") || return 1
  if [ "$added" != "$3" ]; then echo "packages added: $added (expected: $3)"; return 1; fi
  if [ "$removed" != "$4" ]; then echo "packages removed: $removed (expected: $4)"; return 1; fi
}
kernel_check() {
  local want got f dirs entries
  want=$(printf 'installed|linux-image-%s=%s\ninstalled|linux-modules-%s=%s\n' "$KERNEL_ABI" "$KERNEL_VERSION" "$KERNEL_ABI" "$KERNEL_VERSION" | LC_ALL=C sort)
  got=$(kernel_family) || return 1
  if [ "$got" != "$want" ]; then echo "kernel packages are not exactly the installed pin: $got"; return 1; fi
  for f in "$kernel_root"/boot/vmlinuz-* "$kernel_root"/boot/initrd.img-* "$kernel_root"/boot/System.map-* "$kernel_root"/boot/config-*; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    case "$f" in *-"$KERNEL_ABI") ;; *) echo "boot file of another kernel: ${f##*/}"; return 1 ;; esac
  done
  if [ ! -f "$kernel_root/boot/vmlinuz-$KERNEL_ABI" ] || [ ! -f "$kernel_root/boot/initrd.img-$KERNEL_ABI" ]; then
    echo 'pinned kernel or its initrd is missing in /boot'; return 1
  fi
  dirs=$(ls -1 "$kernel_root/lib/modules") || return 1
  if [ "$dirs" != "$KERNEL_ABI" ]; then echo "module trees: $dirs"; return 1; fi
  # Only GRUB `linux` commands count: a comment or title naming the pin proves nothing.
  entries=$(grep -E '^[[:space:]]*linux(efi)?[[:space:]]+[^[:space:]]*vmlinuz-' "$kernel_root/boot/grub/grub.cfg" | grep -o 'vmlinuz-[^ ]*' | LC_ALL=C sort -u) ||
    { echo 'grub.cfg boots no kernel'; return 1; }
  if [ "$entries" != "vmlinuz-$KERNEL_ABI" ]; then echo "grub.cfg kernels: $entries"; return 1; fi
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
kernel_sha_check "linux-image-$KERNEL_ABI=$KERNEL_VERSION" "$KERNEL_IMAGE_SHA256"
kernel_sha_check "linux-modules-$KERNEL_ABI=$KERNEL_VERSION" "$KERNEL_MODULES_SHA256"
installed_names > /run/packages-before.txt
kernel_archives=/var/cache/apt/archives/gogo-kernel
mkdir -m 0755 "$kernel_archives"
"${apt[@]}" -o "Dir::Cache::archives=$kernel_archives" -o APT::Keep-Downloaded-Packages=true \
  install "linux-image-$KERNEL_ABI=$KERNEL_VERSION" "linux-modules-$KERNEL_ABI=$KERNEL_VERSION"
# Hash the archives retained by this install, even when apt-cache showed only one pocket.
(
  cd "$kernel_archives"
  printf '%s  %s\n' \
    "$KERNEL_IMAGE_SHA256" "linux-image-${KERNEL_ABI}_${KERNEL_VERSION}_amd64.deb" \
    "$KERNEL_MODULES_SHA256" "linux-modules-${KERNEL_ABI}_${KERNEL_VERSION}_amd64.deb" | sha256sum -c -
)
rm -rf "$kernel_archives"
installed_names > /run/packages-after.txt
# The install adds exactly the two pinned packages: a new dependency never enters the image unlocked.
kernel_delta_check /run/packages-before.txt /run/packages-after.txt "$(printf 'linux-image-%s\nlinux-modules-%s\n' "$KERNEL_ABI" "$KERNEL_ABI" | LC_ALL=C sort)" ''
rm -f /run/packages-before.txt /run/packages-after.txt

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

# RootlessKit binds published ports in the guest, while Moby allocates them
# from the bridge namespace's own ip_local_port_range.
port_range=net.ipv4.ip_local_port_range
printf '%s = 10000 32767\n' "$port_range" > /etc/sysctl.d/99-rootless-docker-ports.conf
sysctl -p /etc/sysctl.d/99-rootless-docker-ports.conf

echo '== rootless docker user service'
# Docker 29 defaults to retaining compressed registry blobs alongside unpacked layers.
# Select the classic single-platform store before the daemon first sees any images.
as_user mkdir -p "/home/$user/.config/docker"
as_user tee "/home/$user/.config/docker/daemon.json" >/dev/null <<'JSON'
{"features":{"containerd-snapshotter":false},"storage-driver":"overlay2"}
JSON
as_user dockerd-rootless-setuptool.sh install
wait_for 120 "[[ -S /run/user/$uid/docker.sock ]]"
[[ $(as_user docker info --format '{{.Driver}}') == overlay2 ]]
info=$(as_user docker info --format '{{.CgroupVersion}}|{{.CgroupDriver}}|{{json .SecurityOptions}}')
echo "docker info: $info"
[[ $info == 2\|systemd\|*rootless* ]]
client_range=$(sysctl -n "$port_range")
read -r client_low client_high <<< "$client_range"
# RootlessKit mounts the detached netns inside the child's mount namespace.
rootless_state="/run/user/$uid/dockerd-rootless"
child_pid=$(cat "$rootless_state/child_pid")
[[ $child_pid =~ ^[1-9][0-9]*$ ]]
bridge_ns="/proc/$child_pid/root$rootless_state/netns"
allocator_range=$(nsenter --net="$bridge_ns" sysctl -n "$port_range")
read -r allocator_low allocator_high <<< "$allocator_range"
echo "KVM client_range=$client_low-$client_high allocator_range=$allocator_low-$allocator_high"
[[ $client_low == 10000 && $client_high == 32767 && $allocator_low == 32768 && $allocator_high == 60999 ]]
controllers=$(cat "/sys/fs/cgroup/user.slice/user-$uid.slice/user@$uid.service/cgroup.controllers")
for controller in cpu cpuset io memory pids; do [[ " $controllers " == *" $controller "* ]]; done
as_user docker buildx version

echo '== F-05 host tools as admission (python3, openssl, docker compose from the locked plugin)'
as_user python3 -I -c 'import sys; assert sys.version_info[0] == 3, sys.version'
as_user openssl version
compose_short=$(as_user docker compose version --short)
[[ ${compose_short#v} == "$COMPOSE_VERSION" ]] || { echo "docker compose $compose_short is not the locked $COMPOSE_VERSION"; exit 1; }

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

echo '== F-05 model cache: root-owned, read-only to admission, path named by the manifest sha256'
f05_root=/opt/gogo/f05
models_dir="$f05_root/models/$F05_MODELS_SHA256"
[[ $(sha256sum "$payload/models.json" | cut -d' ' -f1) == "$F05_MODELS_SHA256" ]] || { echo 'payload models.json is not the locked manifest'; exit 1; }
[[ ! -e $f05_root ]] || { echo "$f05_root already exists"; exit 1; }
# Every member is checked before root extracts anything: exactly the directories and regular files the manifest names
# (hub layout of fetch_models.py plus the cache stamp), each once and at its manifest size. A hard link, symlink, device,
# FIFO, sparse or other special member, an unexpected or duplicate path, or a missing one refuses the archive.
python3 -I -B - "$payload/models.json" "$payload/f05-models.tar" <<'PY'
import json, sys, tarfile

manifest, archive = sys.argv[1], sys.argv[2]
doc = json.load(open(manifest, "rb"))
dirs, files = {".", "hub"}, {"f05-models.sha256": 64}
for repo in doc["repos"]:
    base = "hub/models--" + repo["repo"].replace("/", "--")
    snapshot = base + "/snapshots/" + repo["revision"]
    dirs.update({base, base + "/refs", base + "/snapshots", snapshot})
    files[base + "/refs/main"] = len(repo["revision"])
    for entry in repo["files"]:
        path = snapshot + "/" + entry["path"]
        parts = path.split("/")
        dirs.update("/".join(parts[:i]) for i in range(1, len(parts)))
        files[path] = entry["size"]
if dirs & set(files):
    sys.exit("model archive: the manifest names one path as a file and a directory")
seen = set()
with tarfile.open(archive, "r:") as tar:
    for member in tar:
        name = member.name[2:] if member.name.startswith("./") else member.name
        name = name.rstrip("/") or "."
        if member.sparse is not None:
            sys.exit(f"model archive: sparse member {name!r}")
        if name in seen:
            sys.exit(f"model archive: duplicate member {name!r}")
        seen.add(name)
        if name in files:
            if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.size != files[name]:
                sys.exit(f"model archive: {name!r} is not a regular file of its manifest size")
        elif name in dirs:
            if member.type != tarfile.DIRTYPE:
                sys.exit(f"model archive: {name!r} is not a directory")
        else:
            sys.exit(f"model archive: {name!r} is not named by the manifest")
missing = sorted(((dirs - {"."}) | set(files)) - seen)
if missing:
    sys.exit(f"model archive: missing {missing[0]!r}")
print(f"model archive: {len(seen)} members match the manifest")
PY
install -d -m 0755 "$f05_root/models" "$f05_root/licenses"
mkdir -m 0700 "$models_dir.partial"
tar -xf "$payload/f05-models.tar" -C "$models_dir.partial" --no-same-owner --no-same-permissions
if [[ -n $(find "$models_dir.partial" ! -type d ! -type f) ]]; then echo 'model cache holds a link or special file'; exit 1; fi
find "$models_dir.partial" -type d -exec chmod 0755 {} +
find "$models_dir.partial" -type f -exec chmod 0444 {} +
mv "$models_dir.partial" "$models_dir"
install -m 0444 "$payload"/f05-notices/* "$f05_root/licenses/"
chown -R root:root "$f05_root"
want_models="F05 models: verify ok ($F05_MODELS_FILES files, manifest $F05_MODELS_SHA256)"
got_models=$(python3 -I -B "$payload/fetch_models.py" verify "$payload/models.json" "$models_dir")
[[ $got_models == "$want_models" ]] || { echo "model cache: $got_models"; exit 1; }
# The admission user reads every byte and cannot change the cache.
got_models=$(as_user python3 -I -B "$payload/fetch_models.py" verify "$payload/models.json" "$models_dir")
[[ $got_models == "$want_models" ]] || { echo "model cache as admission: $got_models"; exit 1; }
as_user test ! -w "$models_dir"
as_user test ! -w "$f05_root/models"
echo "$models_dir $want_models" > "$stage/f05-models-verified.txt"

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
# The purge removes exactly kernel.purge and adds nothing.
kernel_delta_check /run/packages-before.txt /run/packages-after.txt '' "$(printf '%s\n' "${KERNEL_PURGE[@]}" | LC_ALL=C sort)"
rm -f /run/packages-before.txt /run/packages-after.txt
kernel_check

echo '== versions'
{
  # Installed, not observed booting: the self-acceptance boots this image (same sha256) and must pass every slot.
  echo "kernel-installed $KERNEL_ABI linux-image-$KERNEL_ABI=$(dpkg-query -W -f '${Version}' "linux-image-$KERNEL_ABI") sha256 $KERNEL_IMAGE_SHA256 linux-modules-$KERNEL_ABI sha256 $KERNEL_MODULES_SHA256"
  echo "build-vm-kernel $(uname -r)"
  echo "node $(/usr/local/bin/node -v) npm $(/usr/local/bin/npm -v)"
  as_user docker version --format 'docker {{.Server.Version}} {{.Client.Version}}'
  echo "docker-compose $(as_user docker compose version --short)"
  echo "python3 $(as_user python3 -I -c 'import platform; print(platform.python_version())')"
  as_user openssl version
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
