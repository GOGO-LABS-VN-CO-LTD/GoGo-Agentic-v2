#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077

fail() { printf '%s\n' "BLOCKED: $1" >&2; exit 1; }
[[ ${BRAIN_REAL_GATE0:-} == approved ]] || fail 'Gate 0 approval required'
[[ ${GITHUB_RUN_ID:-} =~ ^[0-9]+$ && ${GITHUB_RUN_ATTEMPT:-} =~ ^[0-9]+$ ]] || fail 'missing workflow run identity'
[[ ${BRAIN_REAL_CANDIDATE_SHA:-} =~ ^[a-f0-9]{40}$ ]] || fail 'invalid candidate SHA'
[[ ${BRAIN_REAL_APPROVAL_ID:-} =~ ^[a-f0-9]{32}$ ]] || fail 'invalid brain approval ID'
[[ ${BRAIN_REAL_HARNESS_DIGEST:-} =~ ^[a-f0-9]{64}$ ]] || fail 'invalid approved harness digest'
[[ ${BRAIN_REAL_HARNESS_TREE:-} =~ ^[a-f0-9]{40}:[a-f0-9]{40}$ ]] || fail 'invalid approved harness tree'
[[ ${BRAIN_REAL_HARNESS_SOURCE:-} == develop || ${BRAIN_REAL_HARNESS_SOURCE:-} == candidate-approved ]] ||
  fail 'invalid approved harness source'
control=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
# Trusted policy selects the evidence contract before dispatch (A3 rev2 §2). Only legacy runs here;
# the A3 revision 2 contract stays dormant until policy opens v2 admission.
contract=$(python3 -IB "$control/cops.py" select "$control/contract-policy.json") || fail 'contract selection refused'
[[ "$contract" == legacy ]] || fail 'contract v2 is dormant'
compose_file=${BRAIN_REAL_COMPOSE:?}
[[ "$compose_file" == "$control/compose.yml" ]] || fail 'protected Compose path required'
candidate=${BRAIN_REAL_CANDIDATE_DIR:?}
[[ "$candidate" == /* && $(git -C "$candidate" rev-parse HEAD) == "$BRAIN_REAL_CANDIDATE_SHA" ]] ||
  fail 'checkout does not match candidate'
[[ ${BRAIN_REAL_OPENAPI_SHA256:-} =~ ^[a-f0-9]{64}$ ]] || fail 'Gate 0 OpenAPI pin required'
[[ ${BRAIN_REAL_NODE_IMAGE:-} =~ ^node:[a-zA-Z0-9._-]+@sha256:[a-f0-9]{64}$ ]] || fail 'Gate 0 Node image pin required'
for name in BRAIN_REAL_SEARCH_MS BRAIN_REAL_INGEST_MS BRAIN_REAL_REBUILD_MS BRAIN_REAL_DRIVER_MINUTES; do
  [[ ${!name:-} =~ ^[1-9][0-9]{0,5}$ ]] || fail "Gate 0 budget missing: $name"
done
(( BRAIN_REAL_SEARCH_MS >= 20 && BRAIN_REAL_SEARCH_MS <= 5000 &&
  BRAIN_REAL_INGEST_MS <= 600000 && BRAIN_REAL_REBUILD_MS <= 600000 &&
  BRAIN_REAL_DRIVER_MINUTES <= 30 )) || fail 'budget out of range'

evidence=${BRAIN_REAL_EVIDENCE_DIR:?}
dependencies=${BRAIN_REAL_NODE_MODULES:-}
[[ "$evidence" == /* && -d "$evidence" && ! -L "$evidence" && -z $(ls -A "$evidence") ]] || fail 'fresh evidence directory required'
[[ "$dependencies" == /* && -f "$dependencies/tsx/dist/cli.mjs" &&
  -f "$dependencies/.brain-real-lock-sha256" ]] || fail 'Gate 0 offline Linux ARM64 dependency bundle required'
lock=$(git -C "$candidate" show "$BRAIN_REAL_CANDIDATE_SHA:package-lock.json" | shasum -a 256)
[[ $(<"$dependencies/.brain-real-lock-sha256") == "${lock%% *}" ]] || fail 'offline bundle does not match candidate lockfile'

project=brain-real-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT
compose=(docker compose --env-file /dev/null --project-name "$project" --file "$compose_file" \
  --file "$control/brain-real.dependencies.yml")
image='cognee/cognee:1.6.10@sha256:b000b272e7216d55e8e961b1badf8961d9f978d5d84b20e69a7757bac21d6906'
image_digest=${image##*:}
network=${project}_brain-net
suite=${project}-suite
scratch=$(mktemp -d "$evidence/.working.XXXXXXXX")
owns_project=0
container=''
sampler=''
watchdog=''
fault_controller=''
started=$SECONDS
# Suite caps (README "Suite container caps"). With the registry this keeps
# the Gate 0 phase e envelope: Cognee 2 CPU / 6 GiB plus two 1 CPU / 1 GiB
# containers. No swap; the suite dies before Cognee under memory pressure.
suite_tap_max=$(( 8 * 1024 * 1024 ))

stop_fault_controller() {
  if [[ -n "$fault_controller" ]]; then
    kill "$fault_controller" 2>/dev/null || true
    wait "$fault_controller" 2>/dev/null || true
    fault_controller=''
  fi
}

finish() {
  status=$?
  trap - EXIT
  trap '' INT TERM HUP
  [[ -z "$watchdog" ]] || kill "$watchdog" 2>/dev/null || true
  [[ -z "$sampler" ]] || kill "$sampler" 2>/dev/null || true
  stop_fault_controller
  if [[ -n "$container" ]]; then
    # Export fixed fields only. Request paths, headers, messages and bodies
    # may contain fixture or credential material.
    if ! docker logs "$container" 2>&1 | LC_ALL=C awk '
      /" (2[0-9][0-9]|4[0-9][0-9]|5[0-9][0-9]) / {
        if (match($0, /" [245][0-9][0-9] /)) count[substr($0, RSTART+2, 3)]++
      }
      END {for (status in count) printf "status=%s count=%d\n", status, count[status]}
    ' >> "$evidence/cognee-redacted.log"; then
      status=1
    fi
  fi
  if [[ "$owns_project" == 1 ]]; then
    bash "$control/cleanup-real.sh" "$project" >/dev/null 2>&1 || status=1
  fi
  # Remove the exported candidate tree and staged evidence.
  bash "$control/cleanup-scratch.sh" "$evidence" || status=1
  exit "$status"
}
trap finish EXIT
trap 'exit 124' HUP INT TERM

# Export only the reviewed tree. The candidate checkout and its .git stay off the mount.
# Hosted preflight runs the same export, so both see the same archive content.
mkdir "$scratch/source" "$scratch/runtime" "$scratch/acks"
bash "$control/export-candidate.sh" "$candidate" "$BRAIN_REAL_CANDIDATE_SHA" "$scratch/source" ||
  fail 'candidate archive is missing the brain-real suite'
candidate_harness_digest=$(shasum -a 256 "$scratch/source/test/brain-real/matrix.test.ts")
[[ "${candidate_harness_digest%% *}" == "$BRAIN_REAL_HARNESS_DIGEST" ]] ||
  fail 'candidate harness differs from hosted authorization'
mkdir "$scratch/source/node_modules"
chmod 755 "$scratch/source"

# Leave time for the project-scoped cleanup before the workflow's step deadline.
(( BRAIN_REAL_DRIVER_MINUTES * 60 > 20 )) || fail 'insufficient driver budget'
(
  sleep "$(( BRAIN_REAL_DRIVER_MINUTES * 60 - 20 ))" &
  sleeper=$!
  trap 'kill "$sleeper" 2>/dev/null || true; exit' TERM
  wait "$sleeper"
  kill -TERM "$$"
) &
watchdog=$!

label="com.docker.compose.project=$project"
filter="label=$label"
for kind in container network volume; do
  existing=$(docker "$kind" ls -q --filter "$filter") || fail "cannot inspect project $kind inventory"
  [[ -z "$existing" ]] || fail 'project identity already in use'
done
existing=$(docker ps -aq --filter "name=^/${suite}$") || fail 'cannot inspect suite identity'
[[ -z "$existing" ]] || fail 'suite identity already in use'
cognee_image_id=$(docker image inspect --format '{{.Id}}' "$image") || fail 'pinned Cognee image missing'
[[ $(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$BRAIN_REAL_NODE_IMAGE") == linux/arm64 ]] ||
  fail 'pinned Node image missing or wrong architecture'

owns_project=1
# One JWT secret per run, so a Cognee worker restart keeps the run's tokens valid. It reaches only
# the environment of this one Compose process (never argv, the suite, a log or evidence).
jwt_secret=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
[[ "$jwt_secret" =~ ^[a-f0-9]{64}$ ]] || fail 'could not generate the run auth secret'
BRAIN_JWT_SECRET=$jwt_secret "${compose[@]}" up --detach --pull never --wait --wait-timeout 60 cognee registry >/dev/null
jwt_secret=''
container=$("${compose[@]}" ps --quiet cognee)
[[ "$container" =~ ^[a-f0-9]{12,64}$ ]] || fail 'unexpected Cognee container identity'
[[ $(docker inspect --format '{{.Image}}' "$container") == "$cognee_image_id" ]] || fail 'running image differs from pin'
[[ $(docker network inspect --format '{{.Internal}}' "$network") == true ]] || fail 'network is not internal'
[[ $(docker inspect --format '{{len .NetworkSettings.Networks}}' "$container") == 1 &&
  -z $(docker port "$container") ]] || fail 'Cognee network or published port differs from control'
docker exec "$container" sh -ec '
  test "$ENABLE_BACKEND_ACCESS_CONTROL" = true
  test "$REQUIRE_AUTHENTICATION" = true
  test "$TELEMETRY_DISABLED" = 1
  test "$HF_HUB_OFFLINE" = 1
  test -n "$FASTAPI_USERS_JWT_SECRET"
  if env | cut -d= -f1 | LC_ALL=C grep -Eq "^(DEFAULT_USER_|LLM_API_KEY$|OPENAI_API_KEY$)"; then exit 1; fi
' || fail 'unsafe Cognee runtime configuration'

# Export a projection of the startup record. The raw log never reaches evidence.
if docker logs "$container" 2>&1 |
  LC_ALL=C awk 'tolower($0) ~ /auth posture:.*(multi.tenant|access control.*(enabled|true))/ { seen=1 }
    END { exit !seen }'; then
  printf '%s\n' 'auth posture: access control enabled' > "$evidence/auth-posture.txt"
else
  printf '%s\n' 'auth posture: unconfirmed' > "$evidence/auth-posture.txt"
  fail 'live startup posture is missing'
fi
# Cognee warns at startup when it falls back to a per-process random JWT secret.
generated=$(docker logs "$container" 2>&1 | LC_ALL=C grep -Fc 'FASTAPI_USERS_JWT_SECRET is not set' || true)
[[ "$generated" == 0 ]] || fail 'Cognee generated a per-process auth secret'
printf 'startup auth posture matched; raw fields removed\n' > "$evidence/cognee-redacted.log"
qualification_eligible=false
[[ "$BRAIN_REAL_HARNESS_SOURCE" == develop ]] && qualification_eligible=true
printf '{"runId":"%s","candidateSha":"%s","approvalId":"%s","harnessTree":"%s","harnessDigest":"%s","harnessSource":"%s","qualificationEligible":%s,"image":"%s","node":"%s","openApiDigest":"%s","lockDigest":"%s"}\n' \
  "$project" "$BRAIN_REAL_CANDIDATE_SHA" "$BRAIN_REAL_APPROVAL_ID" "$BRAIN_REAL_HARNESS_TREE" \
  "$BRAIN_REAL_HARNESS_DIGEST" "$BRAIN_REAL_HARNESS_SOURCE" "$qualification_eligible" "$image" \
  "$BRAIN_REAL_NODE_IMAGE" "$BRAIN_REAL_OPENAPI_SHA256" "${lock%% *}" > "$evidence/pin.json"

sample() {
  local stats disk oom
  stats=$(docker stats --no-stream --format '{{.CPUPerc}}|{{.MemUsage}}|{{.BlockIO}}' "$container") || return 1
  disk=$(docker inspect --size --format '{{.SizeRw}}' "$container") || return 1
  oom=$(docker inspect --format '{{.State.OOMKilled}}' "$container") || return 1
  [[ "$stats" =~ ^[a-zA-Z0-9.%\ /\|]+$ && "$disk" =~ ^[0-9]+$ && "$oom" == false ]] || return 1
  printf '{"elapsedSeconds":%s,"cogneeStats":"%s","writableBytes":%s,"oomKilled":false}\n' "$((SECONDS - started))" "$stats" "$disk" >> "$evidence/stats.jsonl"
}
sample || fail 'initial resource sampler failed'
(
  while sleep 5; do
    sample || { printf '{"trigger":"sampler_or_oom"}\n' >> "$evidence/stats.jsonl"; kill -TERM "$$"; exit 1; }
  done
) &
sampler=$!

export BRAIN_REAL=1 BRAIN_REAL_RUN_ID="$project" BRAIN_REAL_ENDPOINT=http://cognee:8000 BRAIN_REAL_IMAGE_SHA256="$image_digest"
export BRAIN_REAL_CONTRACT="$contract"
export BRAIN_REAL_SEARCH_MS BRAIN_REAL_INGEST_MS BRAIN_REAL_REBUILD_MS
# No fixture or credential is used for the in-container egress check.
docker exec "$container" sh -ec '
  awk "NR > 1 && \$2 == \"00000000\" { found=1 } END { exit found }" /proc/net/route
  result=0
  curl --noproxy "*" --connect-timeout 1 --max-time 2 --silent --output /dev/null \
    http://192.0.2.1/ || result=$?
  test "$result" = 7
' || fail 'external IPv4 route present or egress probe unavailable'
mkdir "$scratch/seed"
printf '%s\n' 'offline-config-and-external-ipv4-route-blocked' > "$scratch/seed/egress"
cp "$evidence/auth-posture.txt" "$evidence/pin.json" "$evidence/cognee-redacted.log" "$scratch/seed/"
# Keep the tmpfs mounted after the test process exits, through evidence collection.
docker run --detach --pull never --name "$suite" --label "$label" --network "$network" --read-only \
  --cpus 1 --memory 1g --memory-swap 1g --pids-limit 256 --oom-score-adj 1000 \
  --ulimit nofile=1024:1024 --ulimit fsize=16777216:16777216 --log-driver none \
  --cap-drop ALL --security-opt=no-new-privileges --user "$(id -u):$(id -g)" --workdir /suite \
  --mount "type=bind,source=$scratch/source,target=/suite,readonly" \
  --mount "type=bind,source=$control/../../test/fixtures/brain-synthetic,target=/suite/test/fixtures/brain-synthetic,readonly" \
  --mount "type=bind,source=$control/brain-real-matrix.json,target=/suite/deploy/cognee/brain-real-matrix.json,readonly" \
  --mount "type=bind,source=$dependencies,target=/suite/node_modules,readonly" \
  --mount "type=bind,source=$scratch/acks,target=/acks,readonly" \
  --mount "type=bind,source=$scratch/seed,target=/seed,readonly" \
  --tmpfs /work:rw,nosuid,nodev,size=64m,nr_inodes=4096,mode=1777 \
  --tmpfs /tmp:rw,nosuid,nodev,size=64m,nr_inodes=4096,mode=1777 \
  --env BRAIN_REAL --env BRAIN_REAL_RUN_ID --env BRAIN_REAL_ENDPOINT --env BRAIN_REAL_IMAGE_SHA256 --env BRAIN_REAL_CONTRACT \
  --env BRAIN_REAL_CANDIDATE_SHA --env BRAIN_REAL_OPENAPI_SHA256 --env BRAIN_REAL_SEARCH_MS --env BRAIN_REAL_INGEST_MS \
  --env BRAIN_REAL_REBUILD_MS --env BRAIN_REAL_EVIDENCE_DIR=/work \
  "$BRAIN_REAL_NODE_IMAGE" sleep infinity >/dev/null
docker exec "$suite" sh -ec 'cp /seed/* /work/'

# Only the validated controls below can manipulate the project container.
# The suite never mounts the Docker socket.
(
  trap 'docker unpause "$container" >/dev/null 2>&1 || true; exit' TERM
  while ! docker exec "$suite" test -f /work/pause.request; do sleep 0.1; done
  docker pause "$container" >/dev/null || exit 1
  touch "$scratch/acks/paused"
  until docker exec "$suite" test -f /work/unpause.request; do sleep 0.1; done
  docker unpause "$container" >/dev/null || exit 1
  touch "$scratch/acks/resumed"
) &
fault_controller=$!

(
  docker exec "$suite" node --import tsx --test --test-reporter=tap --test-concurrency=1 \
    test/brain-real/matrix.test.ts 2>&1 | head -c "$suite_tap_max" > "$scratch/raw-tap"
) &
suite_process=$!
result=0
wait "$suite_process" || result=$?
# Failure diagnostics for the job log. Candidate output is never echoed: only
# control-chosen labels, BR IDs with a fixed verdict word, TAP counts and the
# type/size of control-known evidence names are printed.
suite_summary() {
  local tap="$scratch/raw-tap" label id verdict name info
  printf 'suite exit status: %d; raw-tap bytes: %d\n' "$result" "$(wc -c < "$tap" 2>/dev/null || echo 0)" >&2
  for label in tests pass fail cancelled skipped todo; do
    LC_ALL=C grep -a -E -o "^# $label [0-9]{1,6}$" "$tap" 2>/dev/null | tail -n 1 >&2 || true
  done
  for id in $(seq -w 1 33); do
    verdict=$(LC_ALL=C grep -a -E -o "error: 'BR-$id (PASS|FAIL|BLOCKED) " "$tap" 2>/dev/null | head -n 1 | LC_ALL=C grep -a -E -o 'PASS|FAIL|BLOCKED' || true)
    [[ -z "$verdict" ]] && LC_ALL=C grep -a -E -q "^ *ok [0-9]+ - BR-$id$" "$tap" 2>/dev/null && verdict=ok
    printf 'BR-%s %s\n' "$id" "${verdict:-absent}" >&2
  done
  LC_ALL=C grep -a -E -q '^OCI runtime exec failed' "$tap" 2>/dev/null && printf 'label: oci_exec_failed\n' >&2
  LC_ALL=C grep -a -E -q '^Error response from daemon' "$tap" 2>/dev/null && printf 'label: docker_daemon_error\n' >&2
  LC_ALL=C grep -a -E -q '^(TypeError|SyntaxError|ReferenceError|Error)[:[ ]' "$tap" 2>/dev/null && printf 'label: node_uncaught_error\n' >&2
  for name in receipts.jsonl rebuild-time.json pause.request unpause.request; do
    info=$(docker exec "$suite" stat -c '%F %s' -- "/work/$name" 2>/dev/null) || info=missing
    [[ "$info" =~ ^(regular\ file|regular\ empty\ file|directory|symbolic\ link)\ [0-9]{1,12}$|^missing$ ]] || info=unexpected
    printf 'work/%s: %s\n' "$name" "$info" >&2
  done
}
bash "$control/collect-suite-evidence.sh" "$suite" "$scratch/runtime" || { suite_summary; fail 'could not collect suite evidence'; }
stop_fault_controller
docker kill "$suite" >/dev/null || fail 'could not stop suite'
(( $(wc -c < "$scratch/raw-tap") < suite_tap_max )) || fail 'suite output reached the TAP cap'
# Preserve only TAP structure and the fixed row IDs. Receipts supply diagnostics.
LC_ALL=C awk '
  /^TAP version [0-9]+$/ || /^[[:space:]]*1\.\.[0-9]+$/ ||
  /^[[:space:]]*# (tests|suites|pass|fail|cancelled|skipped|todo) [0-9]+$/ ||
  /^[[:space:]]*(not )?ok [0-9]+ - (BR-[0-9][0-9]|brain-real pinned Cognee Lane B matrix)$/ ||
  /^[[:space:]]*# Subtest: (BR-[0-9][0-9]|brain-real pinned Cognee Lane B matrix)$/ { print }
' "$scratch/raw-tap" > "$evidence/tap.log"
# --timestamps: the daemon-observed time of each access line times the warm-up searches.
docker logs --timestamps "$container" 2>&1 | python3 -IB "$control/validate-real-evidence.py" "$scratch/runtime" "$evidence" "$project" \
  "$BRAIN_REAL_CANDIDATE_SHA" "$image_digest" "$BRAIN_REAL_OPENAPI_SHA256" "$BRAIN_REAL_REBUILD_MS" "$result" \
  "$scratch/acks" "$scratch/source/test/brain-real/matrix.test.ts" ||
  fail 'invalid or incomplete matrix receipts'
(( result == 0 )) || exit "$result"
[[ $(LC_ALL=C awk '/^[[:space:]]+ok [0-9]+ - BR-[0-9][0-9]$/ { n++ } END { print n+0 }' "$evidence/tap.log") == 33 ]] ||
  fail 'matrix did not execute all named rows'
grep -Fxq '# skipped 0' "$evidence/tap.log" && grep -Fxq '# todo 0' "$evidence/tap.log" ||
  fail 'skipped or todo rows'
sample || fail 'final resource sampler failed'
for name in tap.log stats.jsonl cognee-redacted.log auth-posture.txt pin.json; do
  [[ -s "$evidence/$name" ]] || fail 'required evidence missing'
done
[[ -s "$evidence/rebuild-time.json" ]] || fail 'rebuild timing evidence missing'
