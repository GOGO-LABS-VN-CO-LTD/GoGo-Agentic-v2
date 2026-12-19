#!/usr/bin/env bash
# Run by the pinned image's root supervisor with the admission ISO mounted read-only.
set -euo pipefail
umask 022
export PATH=/usr/local/bin:/usr/bin:/bin GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
seed=/run/admission
# The image ships runuser only in /usr/sbin, which is not on PATH (GOGO-82 self-acceptance, run 45140023012).
runuser=/usr/sbin/runuser
status_head=unknown
step=start

# On failure the supervisor reports which of its own steps stopped: a fixed step name and the exit code, never
# command output. The token after the head is never `0`, so this line cannot be read as the success receipt, and
# the success line below is the last write, so a later failure always appends a non-success line.
on_exit() {
  local code=$?
  trap - EXIT
  set +e
  if (( code != 0 )); then
    printf 'admission-v1 %s fail:%s:%d\n' "$status_head" "$step" "$code" 2>/dev/null >/dev/ttyS1
  fi
  systemctl poweroff --no-block
}
trap on_exit EXIT

work=$(mktemp -d /var/tmp/admission.XXXXXXXX)
[[ "$(id -u)" = 0 && "$(id -u admission)" = 1000 ]] || exit 1
step=port
"$runuser" -u admission -- test ! -w /dev/ttyS1
exec 3>/dev/ttyS1
# The optional diagnostic port writes to a host file. Restrict access before running candidate code.
stderr_port=/dev/ttyS3
if ! { [[ -e "$stderr_port" ]] && chmod 0600 "$stderr_port" &&
    "$runuser" -u admission -- test ! -w "$stderr_port"; }; then
  stderr_port=
fi
step=seed
read -r head < "$seed/head"
read -r command < "$seed/command"
# Explicit exit: `set -e` alone does not stop on a failed [[ ]] in every bash, and status_head relies on this check.
[[ "$head" =~ ^[0-9a-f]{40}$ && "$command" =~ ^[a-z][a-z0-9:-]*$ ]] || exit 1
status_head=$head

admission_command=(
  "$runuser" -u admission -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/admission
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null NPM_CONFIG_IGNORE_SCRIPTS=true
  GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$work"
  XDG_RUNTIME_DIR=/run/user/1000 DOCKER_HOST=unix:///run/user/1000/docker.sock
  V2_DOCKER_HOST=unix:///run/user/1000/docker.sock TESTCONTAINERS_RYUK_DISABLED=true
)
as_admission() {
  "${admission_command[@]}" "$@" 3>&-
}

# Keep Git metadata and source under supervisor ownership throughout. Reject
# tracked symlinks/gitlinks and paths reserved for dependencies or build output.
step=checkout
chmod 0755 "$work"
cd "$work"
git init -q --template=
printf '%s\n' "$head" > .git/shallow
git index-pack --stdin < "$seed/candidate.pack" >/dev/null
git checkout --detach "$head" 2>/dev/null
step=tree
git ls-files --stage | awk '$1 != "100644" && $1 != "100755" { bad = 1 } END { exit bad }'
test -z "$(git ls-files -- node_modules dist)"

step=toolchain
test "$(as_admission node -v)" = v22.22.2
test "$(as_admission npm -v)" = 10.9.7
step=install
mkdir node_modules
chown admission:admission node_modules
as_admission npm ci --offline --ignore-scripts --no-audit --no-fund >/dev/null 2>&1
test -d node_modules && test ! -L node_modules
chown -hR root:root node_modules

step=verify
measured_head=$(git rev-parse HEAD)
test "$measured_head" = "$head"
git diff --quiet --no-ext-diff --no-textconv HEAD --
extra_paths=$(git ls-files --others -- . ':(exclude)node_modules')
test -z "$extra_paths"

# The checkout and .git stay root-owned and read-only to admission.
step=gate
chmod -R go-w "$work"
mkdir dist
chown admission:admission dist

g5_clean() {
  local containers scopes
  containers=$(as_admission docker container ls -aq --no-trunc) || return 1
  scopes=$(find /sys/fs/cgroup -type d -name 'docker-*.scope' -print -quit) || return 1
  [[ -z "$containers" && -z "$scopes" ]]
}

g5_fixture() {
  local image info controllers id witness pid membership after readback=0
  read -r image < "$seed/g5-fixture-image"
  [[ "$image" =~ ^[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}$ ]] || return 1
  as_admission env DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus systemctl --user is-active --quiet docker.service
  info=$(as_admission docker info --format '{{.CgroupVersion}}|{{.CgroupDriver}}|{{json .SecurityOptions}}')
  [[ "$info" == 2\|systemd\|*rootless* ]] || return 1
  controllers=$(cat /sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/cgroup.controllers)
  for controller in cpu cpuset io memory pids; do
    [[ " $controllers " == *" $controller "* ]] || return 1
  done
  g5_clean
  id=$(as_admission docker create --pull=never --network=none --entrypoint sleep "$image" 300)
  [[ "$id" =~ ^[0-9a-f]{64}$ ]] || return 1
  # Read the daemon PID and its cgroup with the same UID and /proc view as the suite.
  as_admission docker start "$id" >/dev/null &&
    witness=$(as_admission bash -ec '
      test "$(id -u)" = 1000
      pid=$(docker inspect --format "{{.State.Pid}}" "$1")
      [[ "$pid" =~ ^[1-9][0-9]*$ ]] || exit 1
      read -r membership < "/proc/$pid/cgroup"
      [[ "$membership" == 0::*/docker-"$1".scope ]] || exit 1
      printf "%s %s\n" "$pid" "${membership#0::}"
    ' -- "$id") || readback=$?
  if (( readback == 0 )); then
    read -r pid membership <<< "$witness"
    printf '# g5 fixture live uid=1000 id=%s pid=%s cgroup=%s\n' "$id" "$pid" "$membership"
  fi
  as_admission docker rm --force --volumes "$id" >/dev/null
  g5_clean
  (( readback == 0 )) || return "$readback"
  if [[ -d "/proc/$pid" ]]; then
    if read -r after 2>/dev/null < "/proc/$pid/cgroup"; then
      [[ "$after" != *"$id"* ]] || return 1
    else
      [[ ! -d "/proc/$pid" ]] || return 1
    fi
  fi
  printf '# g5 fixture teardown containers=0 processes=0 cgroups=0\n'
}

if [[ -f "$seed/g5-fixture-image" ]]; then
  step=fixture
  [[ "$command" == test:g5-stop:it ]] || exit 1
  g5_fixture >/dev/ttyS2 2>/dev/null
  before_volumes=$(as_admission docker volume ls -q | sort)
fi

step=gate
suite_status=0
measurements=
gate_args=(npm --ignore-scripts run --silent "$command")
if [[ "$command" == test:it:a && -f "$seed/telegram-process-trace" ]]; then
  gate_args=(V2_TELEGRAM_PROCESS_TRACE=1 "${gate_args[@]}")
fi
if [[ -n "$stderr_port" ]]; then
  node "$seed/guest-stderr.ts" "$stderr_port" "${admission_command[@]}" "${gate_args[@]}" >/dev/ttyS2 2>/dev/null 3>&- || suite_status=$?
else
  as_admission "${gate_args[@]}" >/dev/ttyS2 2>/dev/null || suite_status=$?
fi
if [[ -f "$seed/g5-fixture-image" ]]; then
  step=residue
  g5_clean || exit 1
  after_volumes=$(as_admission docker volume ls -q | sort)
  [[ "$after_volumes" == "$before_volumes" ]] || exit 1
  printf '# g5 suite teardown containers=0 cgroups=0 volume_set=unchanged suite_exit=%d\n' "$suite_status" >/dev/ttyS2
  measurements=' g5-fixture=ok g5-residue=ok'
fi
step=gate
(( suite_status == 0 )) || exit "$suite_status"
# The candidate user never inherits the control port or a host handle.
step=report
printf 'admission-v1 %s 0%s\n' "$measured_head" "$measurements" >&3
