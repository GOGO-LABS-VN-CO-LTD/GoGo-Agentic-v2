#!/usr/bin/env bash
# GOGO-82 PR 3: builds the trusted-admission guest qcow2 on the runner from inputs.lock.json.
# Usage: build.sh <repo-root> <work-dir> <out-dir> [extra-lock-dir]
# Every input is verified (sha256 + signature) before use; nothing from a candidate PR is executed.
# Output: <out-dir>/guest.qcow2 (never an Actions artifact) and <out-dir>/evidence/ (artifact).
set -euo pipefail
umask 022

[[ $# -ge 3 && $# -le 4 ]] || { echo 'Usage: build.sh <repo-root> <work-dir> <out-dir> [extra-lock-dir]' >&2; exit 2; }
repo=$(realpath "$1")
work=$2
out=$3
extra=${4:-}
here="$repo/tools/trusted-admission/guest-image"
lockfile="$here/inputs.lock.json"
vm_timeout=$(( ${BUILD_VM_TIMEOUT_MINUTES:-50} * 60 ))
max_bytes=4294967296
evidence="$out/evidence"
dl="$work/download"
payload="$work/payload"
bin="$work/bin"
rm -rf "$dl" "$payload" "$bin" "$work/cidata" "$work/vmout" "$work/cache"
mkdir -p "$out" "$evidence/sbom" "$dl" "$payload/debs" "$payload/npm/0" "$bin" "$work/cidata" "$work/vmout" "$work/cache"
export XDG_CACHE_HOME="$work/cache" GRYPE_DB_CACHE_DIR="$work/cache/grype-db" SYFT_CHECK_FOR_APP_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false

fail() { echo "::error::$*"; exit 1; }
lock() { jq -er "$1" "$lockfile"; }
fetch() {
  # GitHub release downloads redirect to their object store; every hop must stay on https.
  curl --fail --silent --show-error --proto '=https' --proto-redir '=https' --location --tlsv1.2 \
    --retry 3 --retry-delay 5 --max-time "${3:-600}" --output "$2" --url "$1"
}
check_sha() { [[ "$(sha256sum "$1" | cut -d' ' -f1)" == "$2" ]] || fail "sha256 mismatch for $(basename "$1")"; }
# verify_sig KEYRING SIGNATURE DATA FINGERPRINT...: gpgv exit 0 is not enough, the VALIDSIG signer must be pinned.
# DATA '' = inline-signed file: gpgv writes only the verified content to SIGNATURE.verified, which is what callers read.
verify_sig() {
  local keyring=$1 sig=$2 data=$3 status want args
  shift 3
  args=(--keyring "$keyring" --status-fd 1)
  if [[ -n $data ]]; then args+=("$sig" "$data"); else rm -f "$sig.verified"; args+=(--output "$sig.verified" "$sig"); fi
  status=$(gpgv "${args[@]}" 2>/dev/null) || fail "bad signature: $(basename "$sig")"
  [[ $(grep -c '^\[GNUPG:\] VALIDSIG ' <<<"$status") -eq 1 ]] || fail "expected one VALIDSIG for $(basename "$sig")"
  for want in "$@"; do
    awk -v want="$want" '$2 == "VALIDSIG" && ($3 == want || $NF == want) { found = 1 } END { exit !found }' <<<"$status" && return 0
  done
  fail "signature on $(basename "$sig") is not from a pinned key"
}

echo '::group::Lockfiles and repository pins'
cp "$repo/package.json" "$repo/package-lock.json" "$payload/npm/0/"
lock_dirs=("$payload/npm/0")
extra_lock_sha=''
if [[ -n $extra ]]; then
  extra_lock_sha=$(cat "$extra/commit")
  [[ $extra_lock_sha =~ ^[0-9a-f]{40}$ ]] || fail 'extra lockfile directory has no valid commit record'
  mkdir -p "$payload/npm/1"
  cp "$extra/package.json" "$extra/package-lock.json" "$payload/npm/1/"
  lock_dirs+=("$payload/npm/1")
fi
# Refuses a lock that disagrees with the repo constants or a lockfile resolving outside registry.npmjs.org.
node "$here/lock.ts" prepare "$repo" "$lockfile" "$evidence/inputs.lock.resolved.json" "${lock_dirs[@]}"
echo '::endgroup::'

echo '::group::Ubuntu cloud image'
keyring=$(lock .ubuntu.keyring.path)
check_sha "$keyring" "$(lock .ubuntu.keyring.sha256)"
fetch "$(lock .ubuntu.sha256sumsUrl)" "$dl/SHA256SUMS"
fetch "$(lock .ubuntu.signatureUrl)" "$dl/SHA256SUMS.gpg"
check_sha "$dl/SHA256SUMS" "$(lock .ubuntu.sha256sumsSha256)"
verify_sig "$keyring" "$dl/SHA256SUMS.gpg" "$dl/SHA256SUMS" "$(lock .ubuntu.signerFingerprint)"
image_url=$(lock .ubuntu.url)
grep -Fxq "$(lock .ubuntu.sha256) *${image_url##*/}" "$dl/SHA256SUMS" || fail 'locked image sha256 is not in the signed SHA256SUMS'
fetch "$image_url" "$work/base.img" 900
check_sha "$work/base.img" "$(lock .ubuntu.sha256)"
[[ $(stat -c %s "$work/base.img") -eq $(lock .ubuntu.bytes) ]] || fail 'Ubuntu image size differs from the lock'
echo '::endgroup::'

echo '::group::Node.js'
node_url=$(lock .node.url)
fetch "$(lock .node.releaseKeys.url)" "$dl/node-pubring.kbx"
check_sha "$dl/node-pubring.kbx" "$(lock .node.releaseKeys.sha256)"
fetch "$(lock .node.shasumsUrl)" "$dl/SHASUMS256.txt"
fetch "$(lock .node.signatureUrl)" "$dl/SHASUMS256.txt.sig"
check_sha "$dl/SHASUMS256.txt" "$(lock .node.shasumsSha256)"
mapfile -t node_signers < <(lock '.node.signerFingerprints[]')
verify_sig "$dl/node-pubring.kbx" "$dl/SHASUMS256.txt.sig" "$dl/SHASUMS256.txt" "${node_signers[@]}"
grep -Fxq "$(lock .node.sha256)  ${node_url##*/}" "$dl/SHASUMS256.txt" || fail 'locked Node sha256 is not in the signed SHASUMS256.txt'
fetch "$node_url" "$payload/node.tar.xz"
check_sha "$payload/node.tar.xz" "$(lock .node.sha256)"
echo '::endgroup::'

echo '::group::Docker packages (fetched here, never by the build VM)'
docker_repo=$(lock .docker.repository)
fetch "$(lock .docker.keyUrl)" "$dl/docker.asc"
check_sha "$dl/docker.asc" "$(lock .docker.keySha256)"
gpg --batch --yes --dearmor --output "$dl/docker.gpg" "$dl/docker.asc"
[[ $(gpg --batch --show-keys --with-colons "$dl/docker.gpg" | awk -F: '$1 == "fpr" { print $10; exit }') == "$(lock .docker.keyFingerprint)" ]] ||
  fail 'Docker key fingerprint differs from the lock'
suite=$(lock .docker.suite)
component=$(lock .docker.component)
fetch "$docker_repo/dists/$suite/InRelease" "$dl/docker-InRelease"
verify_sig "$dl/docker.gpg" "$dl/docker-InRelease" '' "$(lock .docker.keyFingerprint)"
packages_sha=$(awk -v path="$component/binary-amd64/Packages" '
  /^SHA256:/ { inside = 1; next } /^[^ ]/ { inside = 0 } inside && $3 == path { print $1 }' "$dl/docker-InRelease.verified")
[[ $packages_sha =~ ^[0-9a-f]{64}$ ]] || fail 'Docker InRelease lists no Packages sha256'
fetch "$docker_repo/dists/$suite/$component/binary-amd64/Packages" "$dl/docker-Packages"
check_sha "$dl/docker-Packages" "$packages_sha"
: > "$payload/debs/debs.sha256"
while IFS=$'\t' read -r filename sha; do
  # The locked sha256 must be the one the signed index publishes for that file.
  awk -v RS= -v file="$filename" -v sha="$sha" '
    index("\n" $0 "\n", "\nFilename: " file "\n") && index("\n" $0 "\n", "\nSHA256: " sha "\n") { found = 1 }
    END { exit !found }' "$dl/docker-Packages" || fail "${filename##*/} is not published with the locked sha256"
  fetch "$docker_repo/$filename" "$payload/debs/${filename##*/}"
  check_sha "$payload/debs/${filename##*/}" "$sha"
  printf '%s  %s\n' "$sha" "${filename##*/}" >> "$payload/debs/debs.sha256"
done < <(jq -er '.docker.debs[] | [.filename, .sha256] | @tsv' "$lockfile")
echo '::endgroup::'

echo '::group::syft and grype'
for tool in syft grype; do
  fetch "$(lock ".tools.$tool.url")" "$dl/$tool.tar.gz"
  check_sha "$dl/$tool.tar.gz" "$(lock ".tools.$tool.sha256")"
  tar -xzf "$dl/$tool.tar.gz" -C "$bin" --no-same-owner "$tool"
  [[ $("$bin/$tool" version -o json | jq -r .version) == "$(lock ".tools.$tool.version")" ]] || fail "$tool version differs"
done
echo '::endgroup::'

echo '::group::SBOMs of the four test images and the cached lockfiles'
mkdir -p "$evidence/sbom/images" "$evidence/sbom/npm"
while read -r ref; do
  name=${ref%%:*}
  "$bin/syft" scan "registry:$name@${ref##*@}" --platform linux/amd64 --source-name "$ref" -q \
    -o "spdx-json=$evidence/sbom/images/${name//\//_}.spdx.json"
done < <(lock '.images[].ref')
for dir in "${lock_dirs[@]}"; do
  lock_sha=$(sha256sum "$dir/package-lock.json" | cut -d' ' -f1)
  "$bin/syft" scan "dir:$dir" --source-name "package-lock-${lock_sha:0:12}" -q \
    -o "spdx-json=$evidence/sbom/npm/package-lock-${lock_sha:0:12}.spdx.json"
done
rm -rf "$work/cache/syft"
echo '::endgroup::'

echo '::group::Payload and NoCloud seed'
install -m 0755 "$bin/syft" "$payload/syft"
install -m 0644 "$here/provision.sh" "$here/admission-supervisor.service" "$here/99-admission-ttyS1.rules" \
  "$here/delegate.conf" "$payload/"
cp "$evidence/inputs.lock.resolved.json" "$payload/inputs.lock.json"
# One line per image: repo:tag@index-digest and the linux/amd64 manifest digest provision.sh must find after pull.
jq -er '.images[] | "\(.ref) \(.amd64)"' "$lockfile" > "$payload/images.txt"
{
  printf 'APT_URI=%q\n' "$(lock .apt.uri)"
  for key in suites components packages remove; do
    printf 'APT_%s=(%s)\n' "${key^^}" "$(jq -er ".apt.$key | map(@sh) | join(\" \")" "$lockfile")"
  done
  printf 'NODE_VERSION=%q\nNPM_VERSION=%q\nNPM_REGISTRY=%q\n' "$(lock .node.version)" "$(lock .node.npm)" "$(lock .npmRegistry)"
  printf 'KERNEL_ABI=%q\nKERNEL_VERSION=%q\n' "$(lock .kernel.abi)" "$(lock .kernel.version)"
  printf 'KERNEL_IMAGE_SHA256=%q\nKERNEL_MODULES_SHA256=%q\n' "$(lock .kernel.imageSha256)" "$(lock .kernel.modulesSha256)"
  printf 'KERNEL_PURGE=(%s)\n' "$(jq -er '.kernel.purge | map(@sh) | join(" ")' "$lockfile")"
} > "$payload/lock.env"
# No default cloud user: uid 1000 is reserved for admission, created by provision.sh.
cat > "$work/cidata/user-data" <<'EOF'
#cloud-config
users: []
disable_root: true
ssh_pwauth: false
package_update: false
package_upgrade: false
runcmd:
  - [/bin/bash, -c, 'mkdir -p /run/payload && mount -t iso9660 -o ro LABEL=PAYLOAD /run/payload && exec /bin/bash /run/payload/provision.sh']
EOF
printf 'instance-id: gogo-admission-guest-build\nlocal-hostname: admission\n' > "$work/cidata/meta-data"
xorriso -as mkisofs -quiet -r -J -V cidata -o "$work/cidata.iso" "$work/cidata"
xorriso -as mkisofs -quiet -r -J -V PAYLOAD -o "$work/payload.iso" "$payload"
echo '::endgroup::'

echo '::group::Provision in QEMU (slirp NIC for apt snapshot, image registry, registry.npmjs.org)'
mv "$work/base.img" "$work/work.qcow2"
qemu-img resize "$work/work.qcow2" 24G
rm -f "$work/out.raw"
truncate -s 512M "$work/out.raw"
set +e
timeout --kill-after=30 "$vm_timeout" qemu-system-x86_64 -nodefaults -no-user-config -machine q35,accel=kvm -cpu host \
  -m 6G -smp 2 -display none -monitor none -no-reboot -nic user,model=virtio-net-pci \
  -drive "file=$work/work.qcow2,if=none,id=gogo-root,format=qcow2,discard=unmap,detect-zeroes=unmap" \
  -device virtio-blk-pci,drive=gogo-root \
  -drive "file=$work/cidata.iso,if=none,id=gogo-cidata,format=raw,readonly=on" \
  -device virtio-blk-pci,drive=gogo-cidata \
  -drive "file=$work/payload.iso,if=none,id=gogo-payload,format=raw,readonly=on" \
  -device virtio-blk-pci,drive=gogo-payload \
  -drive "file=$work/out.raw,if=none,id=gogo-out,format=raw" \
  -device virtio-blk-pci,drive=gogo-out,serial=gogo-out \
  -serial "file:$work/serial.log" < /dev/null
qemu_exit=$?
set -e
truncate -s '<16M' "$work/serial.log"
cp "$work/serial.log" "$evidence/build-serial.log"
if (( qemu_exit == 124 )); then
  fail "build VM timed out after ${vm_timeout}s (exit 124)"
elif (( qemu_exit != 0 )); then
  fail "build VM invocation failed (exit $qemu_exit)"
fi
tar -xf "$work/out.raw" -C "$work/vmout" --no-same-owner --no-same-permissions
for file in status provision.log versions.txt images-verified.txt; do
  if [[ -f $work/vmout/$file && ! -L $work/vmout/$file ]]; then cp "$work/vmout/$file" "$evidence/"; fi
done
if [[ -f $work/vmout/rootfs.spdx.json && ! -L $work/vmout/rootfs.spdx.json ]]; then
  cp "$work/vmout/rootfs.spdx.json" "$evidence/sbom/rootfs.spdx.json"
fi
[[ $(cat "$work/vmout/status" 2>/dev/null) == ok ]] || fail "provisioning did not finish: $(head -c 200 "$work/vmout/status" 2>/dev/null)"
echo '::endgroup::'

echo '::group::Standalone compressed qcow2'
rm -f "$out/guest.qcow2"
qemu-img convert -c -O qcow2 "$work/work.qcow2" "$out/guest.qcow2"
rm -f "$work/work.qcow2" "$work/out.raw" "$work/cidata.iso" "$work/payload.iso"
rm -rf "$payload"
qemu-img check "$out/guest.qcow2"
info=$(qemu-img info --output=json "$out/guest.qcow2")
jq -e '.format == "qcow2" and (."backing-filename" | not) and (."format-specific".data."data-file" | not)' <<<"$info" >/dev/null ||
  fail 'output qcow2 is not self-contained'
bytes=$(stat -c %s "$out/guest.qcow2")
(( bytes <= max_bytes )) || fail "output qcow2 is $bytes bytes, above the 4 GiB contract cap"
image_sha=$(sha256sum "$out/guest.qcow2" | cut -d' ' -f1)
echo '::endgroup::'

echo '::group::grype (report only; the Owner applies the CVE threshold at step B)'
"$bin/grype" db update -q
"$bin/grype" db status -o json > "$evidence/grype-db.json"
mkdir -p "$evidence/grype"
while IFS= read -r -d '' sbom; do
  "$bin/grype" "sbom:$sbom" -q -o json > "$evidence/grype/$(basename "$sbom" .spdx.json).json"
done < <(find "$evidence/sbom" -name '*.spdx.json' -print0 | sort -z)
for report in "$evidence"/grype/*.json; do
  jq --arg name "$(basename "$report" .json)" \
    '{ ($name): ([.matches[].vulnerability.severity] | group_by(.) | map({ (.[0]): length }) | add // {}) }' "$report"
done | jq -s 'add' > "$evidence/grype-summary.json"
rm -rf "$work/cache"
echo '::endgroup::'

built_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
jq -n --arg builtAt "$built_at" --arg sha256 "$image_sha" --argjson bytes "$bytes" \
  --arg key "admission-guest-$(date -u +%Y%m%d)-${image_sha:0:12}.qcow2" \
  --arg inputsLockSha256 "$(sha256sum "$lockfile" | cut -d' ' -f1)" \
  --arg qemu "$(qemu-system-x86_64 --version | head -1)" --argjson info "$info" \
  --slurpfile resolved "$evidence/inputs.lock.resolved.json" --arg extraLockSha "$extra_lock_sha" \
  '{ builtAt: $builtAt, extraLockSha: (if $extraLockSha == "" then null else $extraLockSha end), sha256: $sha256, bytes: $bytes, key: $key, inputsLockSha256: $inputsLockSha256,
     dockerBranch: $resolved[0].docker.branch, aptSnapshot: $resolved[0].apt.snapshot, npmLocks: $resolved[0].npmLocks,
     hostQemu: $qemu, virtualSize: $info."virtual-size" }' > "$evidence/build.json"
cat "$evidence/build.json"
