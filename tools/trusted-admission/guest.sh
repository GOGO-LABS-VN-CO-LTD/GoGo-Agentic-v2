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
step=seed
read -r head < "$seed/head"
read -r command < "$seed/command"
# Explicit exit: `set -e` alone does not stop on a failed [[ ]] in every bash, and status_head relies on this check.
[[ "$head" =~ ^[0-9a-f]{40}$ && "$command" =~ ^[a-z][a-z0-9:-]*$ ]] || exit 1
status_head=$head

as_admission() {
  "$runuser" -u admission -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/admission \
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null NPM_CONFIG_IGNORE_SCRIPTS=true \
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$work" \
    XDG_RUNTIME_DIR=/run/user/1000 DOCKER_HOST=unix:///run/user/1000/docker.sock \
    V2_DOCKER_HOST=unix:///run/user/1000/docker.sock TESTCONTAINERS_RYUK_DISABLED=true "$@" 3>&-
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

# Keep owner-write on checked-out files so admission can edit its own copies.
step=gate
chmod -R go-w "$work"
mkdir dist
chown admission:admission dist
as_admission npm --ignore-scripts run --silent "$command" >/dev/ttyS2 2>/dev/null
# The candidate user never inherits the control port or a host handle.
step=report
printf 'admission-v1 %s 0\n' "$measured_head" >&3
