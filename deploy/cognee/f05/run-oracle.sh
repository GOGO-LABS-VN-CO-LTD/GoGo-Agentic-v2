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
#        run-oracle.sh models <models-dir>   re-verify the pinned weights in <models-dir>; a missing directory fails
#        run-oracle.sh pki <run-dir>         fresh per-run PKI, admission key, secrets and stack.env (refuses reuse)
#        run-oracle.sh up <run-dir> <images.env> <models-dir> | create <run-dir> <images.env> <models-dir> | down <run-dir>
#        run-oracle.sh run <build-dir> <models-dir>   build, models, pki, up, both suites (one TAP stream), down
#        run-oracle.sh diagnose <run-dir>    bounded, redacted service state and log tail on stdout (suite failure path)
# Connected preparation only (#580; never in the offline guest, which carries both from the protected image build):
#        run-oracle.sh fetch-models <models-dir>   download the pinned weights into a new <models-dir>
#        run-oracle.sh pull                        pull every digest-pinned image of the Dockerfile and compose.yml
# Offline commands never fetch or pull: a missing model cache or image fails instead.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
command=${1:-}
out=${2:-}
usage="usage: $0 build <out-dir> | models <models-dir> | pki <run-dir> | up|create <run-dir> <images.env> <models-dir> | down <run-dir> | diagnose <run-dir> | run <build-dir> <models-dir> | fetch-models <models-dir> | pull"
if [[ "$command" == models && -n "$out" ]]; then
  [[ -d "$out" ]] || { echo "F05 models: $out does not exist; fetching is the explicit connected step fetch-models" >&2; exit 1; }
  exec python3 -I -B "$here/fetch_models.py" verify "$here/models.json" "$out"
fi
if [[ "$command" == fetch-models && -n "$out" ]]; then
  exec python3 -I -B "$here/fetch_models.py" fetch "$here/models.json" "$out"
fi
# Resolve the CLI selection once, before any daemon call. Carry the socket into
# child processes so a later context change cannot redirect Compose or Buildx.
pin_docker_endpoint() {
  local expected=unix:///var/run/docker.sock endpoint
  if [[ ${XDG_RUNTIME_DIR:-} == /run/user/1000 && ${DOCKER_HOST:-} == unix:///run/user/1000/docker.sock ]]; then
    expected=unix:///run/user/1000/docker.sock
  fi
  if [[ -n ${DOCKER_HOST:-} && -z ${DOCKER_CONTEXT:-} ]]; then
    endpoint=$DOCKER_HOST
  else
    endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}')
  fi
  [[ $endpoint == "$expected" && ${V2_DOCKER_HOST:-$expected} == "$expected" ]] ||
    { echo "F05: unexpected Docker endpoint (expected $expected)" >&2; return 1; }
  unset DOCKER_CONTEXT
  export DOCKER_HOST="$expected"
}
case "$command" in
  build|pull|create|up|down) pin_docker_endpoint ;;
  # diagnose is best effort (#576 F-06): a refused or unresolvable endpoint is reported, never used, and exits 0.
  diagnose) pin_docker_endpoint || { echo 'F05 diag: Docker endpoint unavailable or refused; no engine query made'; exit 0; } ;;
esac
# Every digest-pinned image the stack uses: the two build bases (Dockerfile FROM) and the third-party services.
pinned_images() {
  sed -n 's/^FROM \([^ ]*@sha256:[0-9a-f]\{64\}\)\( AS [a-z][a-z0-9_-]*\)\{0,1\} *$/\1/p' "$here/Dockerfile"
  sed -n 's/^ *image: *\([^ ]*@sha256:[0-9a-f]\{64\}\) *$/\1/p' "$here/compose.yml"
}
# The image must already be local and carry the pinned repository digest (no tag resolution, no pull).
local_digest() {
  local ref=$1 want="${1%%:*}@${1##*@}"
  docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" 2>/dev/null | grep -Fxq "$want"
}
if [[ "$command" == pull && -z "$out" ]]; then
  pinned=$(pinned_images)
  [[ $(wc -l <<< "$pinned") -eq 4 ]] || { echo "F05 pull: expected 4 digest-pinned images" >&2; exit 1; }
  while read -r ref; do
    docker pull --quiet --platform linux/amd64 "$ref" >&2
    local_digest "$ref" || { echo "F05 pull: $ref does not carry its pinned digest" >&2; exit 1; }
    printf 'F05 pull: %s\n' "$ref" >&2
  done <<< "$pinned"
  exit 0
fi

# The gate's DNS identity. tls-front.conf routes only this SNI; every dialer sends it from its pin (decision 2).
gate_identity=cognee-gate.f05.internal

# Per-run PKI (oracle design decisions 1 and 2). Four CAs, never shared between roles:
#   gate-ca     signs the gate server leaf (SAN DNS gate_identity); trusted by receiver, ingress, broker, operator
#   receiver-ca signs the two receiver client leaves (independent replicas); only their exact digests reach search
#   broker-ca   signs the broker client leaf; only its exact digest reaches login and /users/me
#   admin-ca    signs the seeding operator's client leaf for the admin listener (registration, ingestion, export)
# Keys are 0400. On a CI host every role shares one UID; the mini lane re-checks broker-key custody per UID.
if [[ "$command" == pki && -n "$out" ]]; then
  [[ ! -e "$out" ]] || { echo "F05 pki: $out exists; a run directory is never reused" >&2; exit 1; }
  umask 077
  mkdir -p "$out/pki" "$out/host" "$out/secrets" "$out/collector" "$out/front"
  cd "$out"
  ca() {
    openssl req -x509 -sha256 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -pkeyopt ec_param_enc:named_curve \
      -nodes -days 2 -subj "/CN=gogo-f05-$1" -addext basicConstraints=critical,CA:TRUE \
      -addext keyUsage=critical,keyCertSign,cRLSign -keyout "host/$1.key" -out "host/$1.crt" 2>/dev/null
  }
  leaf() { # name issuer san usage
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -pkeyopt ec_param_enc:named_curve -nodes \
      -subj "/CN=gogo-f05-$1" -keyout "host/$1.key" -out "host/$1.csr" 2>/dev/null
    printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=%s\nextendedKeyUsage=%s\n' "$3" "$4" > "host/$1.ext"
    openssl x509 -req -sha256 -in "host/$1.csr" -CA "host/$2.crt" -CAkey "host/$2.key" -CAcreateserial -days 2 \
      -extfile "host/$1.ext" -out "host/$1.crt" 2>/dev/null
    rm "host/$1.csr" "host/$1.ext"
  }
  digest() { openssl x509 -in "host/$1.crt" -outform DER | sha256sum | cut -d' ' -f1; }
  for name in gate-ca receiver-ca broker-ca admin-ca; do ca "$name"; done
  leaf gate gate-ca "DNS:$gate_identity" serverAuth
  leaf receiver-a receiver-ca URI:urn:gogo:f05:receiver-a clientAuth
  leaf receiver-b receiver-ca URI:urn:gogo:f05:receiver-b clientAuth
  leaf broker broker-ca URI:urn:gogo:f05:broker clientAuth
  leaf operator admin-ca URI:urn:gogo:f05:operator clientAuth
  # Same-CA leaves that are not pinned: the route matrix proves a CA-valid but unpinned leaf is refused.
  leaf receiver-unpinned receiver-ca URI:urn:gogo:f05:receiver-unpinned clientAuth
  leaf broker-unpinned broker-ca URI:urn:gogo:f05:broker-unpinned clientAuth
  openssl genpkey -algorithm ed25519 -out host/admission.key 2>/dev/null
  openssl pkey -in host/admission.key -pubout -out pki/admission.pub
  cp host/gate.crt host/gate.key host/receiver-ca.crt host/broker-ca.crt host/admin-ca.crt pki/
  rm host/*.srl host/gate-ca.key host/receiver-ca.key host/broker-ca.key host/admin-ca.key
  chmod 0444 pki/*.crt pki/admission.pub
  # The gate runs as the image's cognee UID; its key is readable by that UID only through this read-only mount.
  chmod 0444 pki/gate.key
  openssl rand -hex 32 > secrets/pg-admin-password
  # Gate login and password as provisioned by test/integration/pg-fixture.ts bootstrap() (same as PG-A).
  printf 'postgres://v2_brain_gate_fixture:v2-brain_gate-fixture@postgres:5432/test\n' > secrets/gate-dsn
  chmod 0444 secrets/pg-admin-password secrets/gate-dsn
  {
    printf 'F05_RUN_ID=%s\n' "$(date -u +%Y%m%dT%H%M%SZ)-$$"
    printf 'F05_GATE_IDENTITY=%s\n' "$gate_identity"
    printf 'F05_ADMISSION_ISSUER=urn:gogo:f05:receiver\nF05_ADMISSION_KID=f05-%s\n' "$(openssl rand -hex 4)"
    printf 'F05_ADMISSION_AUDIENCE=urn:gogo:f05:cognee-gate\n'
    printf 'F05_RECEIVER_PEERS=%s,%s\n' "$(digest receiver-a)" "$(digest receiver-b)"
    printf 'F05_BROKER_PEERS=%s\n' "$(digest broker)"
    printf 'BRAIN_JWT_SECRET=%s\n' "$(openssl rand -hex 32)"
  } > stack.env
  chmod 0400 host/*.key
  # Container UIDs (cognee 1000, collector 2000, postgres, nginx) differ from the host user: the mounted directories
  # must be traversable, and the collector's must be writable (O_EXCL log, sticky). host/ stays 0700.
  chmod 0755 . pki secrets front
  chmod 1777 collector
  echo "F05 pki: $out"
  exit 0
fi

compose() { # run-dir, compose args...
  local run=$1 project; shift
  # One Compose project per run (#580): concurrent or leftover runs never share containers, volumes or networks.
  project=$(sed -n 's/^F05_RUN_ID=//p' "$run/stack.env" | tr '[:upper:]' '[:lower:]')
  [[ $project =~ ^[0-9]{8}t[0-9]{6}z-[0-9]+$ ]] || { echo "F05 compose: stack.env has no valid F05_RUN_ID" >&2; return 1; }
  F05_RUN_DIR="$run" docker compose --project-name "gogo-f05-$project" --project-directory "$here" -f "$here/compose.yml" \
    --env-file "$run/stack.env" --env-file "$run/ports.env" "$@"
}
# Every per-run secret value (secrets mount, stack.env JWT secret, gate DSN password) and anything bearer- or
# JWT-shaped replaced: a filter over stdin for whatever leaves the run directory. If any of the three values cannot be
# read, nothing free-form leaves (#576 F-05): stdin is drained and one marker line replaces it.
redact() {
  local run=$1 pg jwt dsn
  pg=$(cat "$run/secrets/pg-admin-password" 2>/dev/null) || pg=
  jwt=$(sed -n 's/^BRAIN_JWT_SECRET=//p' "$run/stack.env" 2>/dev/null) || jwt=
  dsn=$(sed -n 's#^postgres://[^:]*:\([^@]*\)@.*#\1#p' "$run/secrets/gate-dsn" 2>/dev/null) || dsn=
  if [[ -z "$pg" || -z "$jwt" || -z "$dsn" ]]; then
    cat > /dev/null
    echo '<output suppressed: a redaction value is unavailable>'
    return 0
  fi
  # Any case of the scheme and any whitespace run before the credential (#576 F-04); the credential is every
  # non-space byte that follows.
  sed -e "s#${pg}#<redacted>#g" -e "s#${jwt}#<redacted>#g" -e "s#${dsn}#<redacted>#g" \
    -e 's#[Bb][Ee][Aa][Rr][Ee][Rr][[:space:]][[:space:]]*[^[:space:]]*#Bearer <redacted>#g' \
    -e 's#eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*#<jwt-redacted>#g'
}
# Service logs and the front's attempt lines on stderr, after the TAP stream ended, redacted.
dump_logs() {
  local run=$1
  compose "$run" logs --no-color --timestamps front cognee-gate collector > "$run/services.log" 2>&1 || true
  { echo "F05 log: --- front, cognee-gate, collector (last 400 lines, redacted) ---"
    tail -n 400 "$run/services.log" | redact "$run" | sed 's/^/F05 log: /'
    echo "F05 log: --- front attempts ---"
    redact "$run" < "$run/front/attempts.log" 2>/dev/null | sed 's/^/F05 log: /' || true
  } >&2
}
# The suite's own view of a stack that never became ready (#576): the offline guest relays only the TAP stream, so
# the suite carries this in its failure. State of every service (exited containers included), the gate's and the
# front's exit facts, and a short log tail; redacted, at most 160 lines of 300 bytes. Best effort: always exits 0.
if [[ "$command" == diagnose && -n "$out" ]]; then
  run=$(cd "$out" 2>/dev/null && pwd) || { echo 'F05 diag: run directory unavailable'; exit 0; }
  {
    echo "--- engine ---"
    docker info --format 'ncpu={{.NCPU}} mem_total={{.MemTotal}} rootless={{range .SecurityOptions}}{{.}} {{end}}' 2>&1 || true
    echo "--- compose ps --all ---"
    compose "$run" ps --all --format '{{.Service}} state={{.State}} status={{.Status}} ports={{.Ports}}' 2>&1 || true
    for service in cognee-gate front; do
      id=$(compose "$run" ps --all --quiet "$service" 2>/dev/null | head -n 1) || id=
      if [[ -n "$id" ]]; then
        docker inspect --format "$service status={{.State.Status}} exit={{.State.ExitCode}} oom_killed={{.State.OOMKilled}} restarts={{.RestartCount}} started={{.State.StartedAt}} finished={{.State.FinishedAt}} error={{.State.Error}}" "$id" 2>&1 || true
        # A running but silent service: busy (slow start) or idle (hung), and how close to its memory limit.
        docker stats --no-stream --format "$service cpu={{.CPUPerc}} mem={{.MemUsage}} mem_pct={{.MemPerc}} pids={{.PIDs}}" "$id" 2>&1 || true
      else
        echo "$service: no container"
      fi
    done
    echo "--- cognee-gate logs (tail 100) ---"
    compose "$run" logs --no-color --timestamps --tail 100 cognee-gate 2>&1 || true
    echo "--- front logs (tail 20) ---"
    compose "$run" logs --no-color --timestamps --tail 20 front 2>&1 || true
  } | redact "$run" | tr -d '\000-\010\013-\037\177' | cut -c1-300 | head -n 160 | sed 's/^/F05 diag: /' || true
  exit 0
fi
if [[ ( "$command" == up || "$command" == create ) && -n "$out" && -n "${3:-}" && -n "${4:-}" ]]; then
  run=$(cd "$out" && pwd)
  [[ -f "$run/stack.env" && ! -e "$run/ports.env" ]] || { echo "F05 $command: needs a fresh pki run dir" >&2; exit 1; }
  [[ -d "$4" ]] || { echo "F05 $command: model cache $4 does not exist" >&2; exit 1; }
  models=$(cd "$4" && pwd)
  python3 -I -B "$here/fetch_models.py" verify "$here/models.json" "$models" >/dev/null
  # Images come only from the verified build (no implicit pull or rebuild): tag them for this run.
  # shellcheck disable=SC1090
  . "$3"
  : "${gate_image:?images.env lacks gate_image}" "${collector_image:?images.env lacks collector_image}"
  # shellcheck disable=SC1091
  . "$run/stack.env"
  # Third-party images (postgres, front) must already be local with the exact digest compose.yml pins (#580: the
  # offline guest preloads them; a connected host runs `pull` first). Nothing is pulled here, and Compose keeps
  # --pull never, so nothing resolves a tag or floats.
  pinned=$(sed -n 's/^ *image: *\([^ ]*@sha256:[0-9a-f]\{64\}\) *$/\1/p' "$here/compose.yml")
  [[ $(wc -l <<< "$pinned") -eq 2 ]] || { echo "F05 $command: expected 2 digest-pinned images in compose.yml" >&2; exit 1; }
  while read -r ref; do
    local_digest "$ref" || { echo "F05 $command: $ref is not local with its pinned digest (run pull when connected)" >&2; exit 1; }
    printf 'F05 %s: third-party %s\n' "$command" "${ref%%:*}@${ref##*@}" >&2
  done <<< "$pinned"
  docker image tag "$gate_image" "gogo-f05-gate:$F05_RUN_ID"
  docker image tag "$collector_image" "gogo-f05-collector:$F05_RUN_ID"
  free() { python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
  printf 'F05_PG_PORT=%s\nF05_ADMIN_PORT=%s\nF05_FRONT_PORT=%s\nF05_MODELS_DIR=%s\n' "$(free)" "$(free)" "$(free)" "$models" \
    > "$run/ports.env"
  compose "$run" config --quiet > "$run/compose-config.log" 2>&1 || { tail -n 40 "$run/compose-config.log" >&2; exit 1; }
  if [[ "$command" == create ]]; then
    # Containers, network and volumes of every service, resolved offline, without starting anything.
    compose "$run" create --no-build --pull never postgres collector cognee-gate front \
      > "$run/compose-create.log" 2>&1 || { tail -n 40 "$run/compose-create.log" >&2; exit 1; }
    echo "F05 create: $run"
    exit 0
  fi
  compose "$run" up --detach --no-build --pull never postgres collector cognee-gate front \
    > "$run/compose-up.log" 2>&1 || { tail -n 40 "$run/compose-up.log" >&2; dump_logs "$run"; exit 1; }
  echo "F05 up: $run"
  exit 0
fi
if [[ "$command" == down && -n "$out" ]]; then
  run=$(cd "$out" && pwd)
  dump_logs "$run"
  compose "$run" logs --no-color > "$run/compose.log" 2>&1 || true
  # A failed teardown fails the command (#580): containers, volumes or the network may be left behind.
  compose "$run" down --volumes --timeout 20 > "$run/compose-down.log" 2>&1 ||
    { tail -n 40 "$run/compose-down.log" >&2; echo "F05 down: compose down --volumes failed for $run" >&2; exit 1; }
  echo "F05 down: $run"
  exit 0
fi
# The integration-cognee lane. stdout carries the image identities, then exactly one TAP stream; everything else goes
# to stderr or to files under the run directory. The stack is torn down on every exit path.
if [[ "$command" == run && -n "$out" && -n "${3:-}" ]]; then
  repo=$(cd "$here/../../.." && pwd)
  # Build output, run PKI, logs and ports live in admission-owned scratch outside the checkout, which stays
  # read-only (#580). Both directories must already exist; nothing is created inside the checkout.
  root=${F05_RUN_ROOT:-$(mktemp -d "${TMPDIR:-/tmp}/f05-run.XXXXXXXX")}
  [[ -d "$root" && -d "$out" ]] || { echo "F05 run: the build directory and F05_RUN_ROOT must exist" >&2; exit 1; }
  root=$(cd "$root" && pwd)
  build=$(cd "$out" && pwd)
  for dir in "$root" "$build"; do
    [[ "$dir/" != "$repo/"* ]] || { echo "F05 run: $dir is inside the checkout" >&2; exit 1; }
  done
  pin_docker_endpoint
  "$0" build "$build"
  "$0" models "$3" >&2
  run="$root/$(date -u +%Y%m%dT%H%M%SZ)-$$"
  "$0" pki "$run" >&2
  # The stack is torn down on every exit; a failed teardown turns a passing lane into a failure (#580).
  # shellcheck disable=SC2329 # invoked by the EXIT trap
  teardown() {
    local status=$?
    trap - EXIT
    if ! "$0" down "$run" >&2; then
      echo "F05 run: compose down failed" >&2
      (( status != 0 )) || status=1
    fi
    exit "$status"
  }
  trap teardown EXIT
  "$0" up "$run" "$build/images.env" "$3" >&2
  cd "$repo"
  # One top-level suite: the 0111 ledger cases are direct cases of the F-05 suite (brain-receiver-ledger.ts).
  V2_COGNEE_IT=1 F05_RUN_DIR="$run" F05_BUILD_DIR="$build" node --import tsx --test --test-reporter=tap \
    --test-concurrency=1 test/integration/brain-f05-cognee.test.ts
  exit 0
fi
[[ "$command" == build && -n "$out" ]] || { echo "$usage" >&2; exit 2; }
mkdir -p "$out"
out=$(cd "$out" && pwd)
run_id=$(date -u +%Y%m%dT%H%M%SZ)-$$
log="$out/build-$run_id.log"

# Nothing resolves remotely (#580). --pull=false does not stop BuildKit from fetching a FROM base that is missing,
# and --network=none covers RUN only, so both bases must already be local with their pinned digest before either
# build starts, and the build runs on the engine's own builder (driver docker, the local image store), never on a
# selected docker-container or remote builder.
bases=$(sed -n 's/^FROM \([^ ]*@sha256:[0-9a-f]\{64\}\)\( AS [a-z][a-z0-9_-]*\)\{0,1\} *$/\1/p' "$here/Dockerfile")
[[ $(wc -l <<< "$bases") -eq 2 ]] || { echo "F05 build: expected 2 digest-pinned FROM bases" >&2; exit 1; }
while read -r ref; do
  local_digest "$ref" || { echo "F05 build: base $ref is not local with its pinned digest (run pull when connected)" >&2; exit 1; }
done <<< "$bases"
# DOCKER_HOST now selects the default context's engine, independent of the saved context.
builder=default
driver=$(docker buildx inspect "$builder" 2>/dev/null | sed -n 's/^Driver: *//p' | head -n 1)
[[ $driver == docker ]] || { echo "F05 build: builder $builder does not use the local docker driver (${driver:-none})" >&2; exit 1; }
for target in gate collector; do
  # No cache (#580): every verifier stage runs again and prints its evidence line; a cached step would print none.
  docker buildx build --builder "$builder" --load --pull=false --network=none --no-cache --target "$target" \
    --tag "gogo-f05-$target:$run_id" --iidfile "$out/$target.iid" --progress=plain "$here" >> "$log" 2>&1 ||
    { echo "F05 build failed for $target; last lines of $log:" >&2; tail -n 40 "$log" >&2; exit 1; }
done

# The verifier lines are the evidence that the mapped symbols match this image.
grep -Fq 'F05 entrypoints: pristine ok' "$log"
grep -Fq 'F05 entrypoints: patched ok' "$log"
grep -Fq 'F05 entrypoints: imports ok' "$log"
grep -Fq 'F05 routes: ok' "$log"
grep -Fq 'F05 recorder: correlation ok' "$log"
grep -Fq 'F05 gate: E evidence and bearer binding ok' "$log"
grep -Fq 'F05 runtime user: gate imports ok' "$log"
grep -Fq 'F05 runtime user: collector readable ok' "$log"

{
  printf 'run_id=%s\n' "$run_id"
  printf 'gate_image=%s\n' "$(cat "$out/gate.iid")"
  printf 'collector_image=%s\n' "$(cat "$out/collector.iid")"
  printf 'platform=%s\n' "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$(cat "$out/gate.iid")")"
  printf 'patch_sha256=%s\n' "$(sha256sum "$here/retrieval.patch" | cut -d' ' -f1)"
  printf 'entrypoints_sha256=%s\n' "$(sha256sum "$here/entrypoints.json" | cut -d' ' -f1)"
} > "$out/images.env"
sed 's/^/F05 image: /' "$out/images.env"
