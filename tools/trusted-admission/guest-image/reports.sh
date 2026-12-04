#!/usr/bin/env bash
# Generate host-side reports from the locked inputs and the provisioned rootfs SBOM.
# Usage: reports.sh <repo-root> <work-dir> <out-dir>
set -euo pipefail
umask 022

repo=$1
work=$2
evidence="$3/evidence"
bin="$work/bin"
export XDG_CACHE_HOME="$work/cache" GRYPE_DB_CACHE_DIR="$work/cache/grype-db" SYFT_CHECK_FOR_APP_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false

image_refs=$(jq -er '.images[].ref' "$repo/tools/trusted-admission/guest-image/inputs.lock.json")
echo '::group::SBOMs of the four test images and the cached lockfiles'
mkdir -p "$evidence/sbom/images" "$evidence/sbom/npm"
while read -r ref; do
  name=${ref%%:*}
  "$bin/syft" scan "registry:$name@${ref##*@}" --platform linux/amd64 --source-name "$ref" -q \
    -o "spdx-json=$evidence/sbom/images/${name//\//_}.spdx.json"
done <<< "$image_refs"
for dir in "$work/report-locks/"*; do
  lock_sha=$(sha256sum "$dir/package-lock.json" | cut -d' ' -f1)
  "$bin/syft" scan "dir:$dir" --source-name "package-lock-${lock_sha:0:12}" -q \
    -o "spdx-json=$evidence/sbom/npm/package-lock-${lock_sha:0:12}.spdx.json"
done
rm -rf "$work/cache/syft"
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
