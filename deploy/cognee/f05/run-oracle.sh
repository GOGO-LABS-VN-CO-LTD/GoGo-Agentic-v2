#!/usr/bin/env bash
# #576 B1 F-05: build and verify the derived Cognee gate image and the collector image.
#
# The gate stage verifies, inside the image built FROM the pinned Cognee digest, that every mapped retrieval file,
# symbol, line and call site in entrypoints.json matches the pristine upstream source, applies retrieval.patch, then
# re-verifies the patched tree, the imports and the admission token golden vector. Any mismatch fails the build, so
# a Cognee digest bump cannot ship an unmapped retrieval path. Nothing is pulled implicitly: both base images are
# pinned by digest in the Dockerfile, and the run records the built image IDs and platform.
#
# Usage: run-oracle.sh build <out-dir>
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
command=${1:-}
out=${2:-}
[[ "$command" == build && -n "$out" ]] || { echo "usage: $0 build <out-dir>" >&2; exit 2; }
mkdir -p "$out"
out=$(cd "$out" && pwd)
run_id=$(date -u +%Y%m%dT%H%M%SZ)-$$
log="$out/build-$run_id.log"

for target in gate collector; do
  docker build --pull=false --network=none --target "$target" --tag "gogo-f05-$target:$run_id" \
    --iidfile "$out/$target.iid" --progress=plain "$here" 2>&1 | tee -a "$log"
done

# The verifier lines are the evidence that the mapped symbols match this image.
grep -Fq 'F05 entrypoints: pristine ok' "$log"
grep -Fq 'F05 entrypoints: patched ok' "$log"
grep -Fq 'F05 entrypoints: imports ok' "$log"

{
  printf 'run_id=%s\n' "$run_id"
  printf 'gate_image=%s\n' "$(cat "$out/gate.iid")"
  printf 'collector_image=%s\n' "$(cat "$out/collector.iid")"
  printf 'platform=%s\n' "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$(cat "$out/gate.iid")")"
  printf 'patch_sha256=%s\n' "$(sha256sum "$here/retrieval.patch" | cut -d' ' -f1)"
  printf 'entrypoints_sha256=%s\n' "$(sha256sum "$here/entrypoints.json" | cut -d' ' -f1)"
} > "$out/images.env"
cat "$out/images.env"
