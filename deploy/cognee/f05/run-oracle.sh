#!/usr/bin/env bash
# #576 B1 F-05: build and verify the derived Cognee gate image and the collector image.
#
# The gate stage verifies, inside the image built FROM the pinned Cognee digest, that every mapped retrieval file,
# symbol, line and call site in entrypoints.json matches the pristine upstream source, applies retrieval.patch, then
# re-verifies the patched tree, the imports and the admission token golden vector. Any mismatch fails the build, so
# a Cognee digest bump cannot ship an unmapped retrieval path. Nothing is pulled implicitly: both base images are
# pinned by digest in the Dockerfile, and the run records the built image IDs and platform.
#
# The full build log stays in <out-dir>; stdout carries only the recorded identities, so a TAP stream that follows
# on the same stdout (npm run test:cognee:it) keeps exactly one summary.
#
# Usage: run-oracle.sh build <out-dir>
#        run-oracle.sh models <models-dir>   fetch the pinned weights into <models-dir>, or re-verify a restored one
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
command=${1:-}
out=${2:-}
if [[ "$command" == models && -n "$out" ]]; then
  if [[ -e "$out" ]]; then exec python3 -I -B "$here/fetch_models.py" verify "$here/models.json" "$out"; fi
  exec python3 -I -B "$here/fetch_models.py" fetch "$here/models.json" "$out"
fi
[[ "$command" == build && -n "$out" ]] || { echo "usage: $0 build <out-dir> | models <models-dir>" >&2; exit 2; }
mkdir -p "$out"
out=$(cd "$out" && pwd)
run_id=$(date -u +%Y%m%dT%H%M%SZ)-$$
log="$out/build-$run_id.log"

for target in gate collector; do
  docker build --pull=false --network=none --target "$target" --tag "gogo-f05-$target:$run_id" \
    --iidfile "$out/$target.iid" --progress=plain "$here" >> "$log" 2>&1 ||
    { echo "F05 build failed for $target; last lines of $log:" >&2; tail -n 40 "$log" >&2; exit 1; }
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
sed 's/^/F05 image: /' "$out/images.env"
