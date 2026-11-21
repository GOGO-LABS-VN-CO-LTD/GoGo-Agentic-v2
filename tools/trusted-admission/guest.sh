#!/usr/bin/env bash
# Run by the pinned image's root supervisor with the admission ISO mounted read-only.
set -euo pipefail
umask 077
seed=/run/admission
work=$(mktemp -d /var/tmp/admission.XXXXXXXX)
trap 'systemctl poweroff --no-block' EXIT
[[ "$(id -u)" = 0 && "$(id -u admission)" = 1000 ]]
runuser -u admission -- test ! -w /dev/ttyS1
exec 3>/dev/ttyS1
read -r head < "$seed/head"
read -r command < "$seed/command"
[[ "$head" =~ ^[0-9a-f]{40}$ && "$command" =~ ^[a-z][a-z0-9:-]*$ ]]
chown admission:admission "$work"
runuser -u admission -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/admission \
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
  XDG_RUNTIME_DIR=/run/user/1000 DOCKER_HOST=unix:///run/user/1000/docker.sock \
  V2_DOCKER_HOST=unix:///run/user/1000/docker.sock TESTCONTAINERS_RYUK_DISABLED=true \
  bash -ec '
    cd "$1"
    git init -q --template=
    printf "%s\n" "$2" > .git/shallow
    git index-pack --stdin < "$3/candidate.pack"
    git checkout --detach "$2"
    test "$(git rev-parse HEAD)" = "$2"
    test "$(node -v)" = v22.22.2
    test "$(npm -v)" = 10.9.7
    npm ci --offline --no-audit --no-fund >&2
    exec npm run --silent "$4"
  ' bash "$work" "$head" "$seed" "$command" 3>&- >/dev/ttyS2 2>/dev/null
# The candidate user never inherits the control port or a host handle.
printf 'admission-v1 %s 0\n' "$head" >&3
