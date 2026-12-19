#!/bin/bash
# Run from the root-owned pilot prep kit on the Colima host.
set -euo pipefail
umask 077
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

sha=${1:?}
daemon=${2:?}
image=${3:?}
repository=${4:?}
worktree_root=${5:?}
base=${6:?}
# The staging script fills this from the same release pin used by the builder.
builder_user='@G5_COLIMA_WORKTREE_OWNER@'
fail() { printf 'BLOCKED workspace write probe %s\n' "$*" >&2; exit 1; }
[[ $builder_user =~ ^[1-9][0-9]*:[1-9][0-9]*$ ]] || fail 'missing staged builder identity'
uid=${builder_user%:*}
gid=${builder_user#*:}
[[ $(id -u) == 0 && $sha =~ ^[a-f0-9]{40}$ && $base =~ ^[a-f0-9]{40}$ &&
   $daemon =~ ^[0-9a-f-]{36}$ && $image =~ ^sha256:[a-f0-9]{64}$ ]] || fail 'invalid pins'
runtime=(sudo -Hu gogo-runtime)
docker=(sudo -Hu gogo-exec /opt/homebrew/bin/docker --host unix:///Users/gogo-exec/.colima/g5/docker.sock)
[[ $("${docker[@]}" info --format '{{.ID}}' </dev/null) == "$daemon" &&
   $("${docker[@]}" image inspect -f '{{.Id}}' "$image" </dev/null) == "$image" ]] || fail 'daemon or image mismatch'
[[ $(cd -P "$worktree_root" && pwd) == "$worktree_root" && "$repository" == /* &&
   "$worktree_root" != *,* && $("${runtime[@]}" git -C "$repository" rev-parse refs/heads/main) == "$base" ]] ||
  fail 'invalid worktree binding'

nonce=$(uuidgen | tr '[:upper:]' '[:lower:]')
[[ $nonce =~ ^[a-f0-9-]{36}$ ]] || fail 'invalid nonce'
name=g5-write-probe-$nonce
root=$worktree_root/run-$(printf '%s\n' "$name" | shasum -a 256 | cut -d' ' -f1)
credential=$name-login
holder=$name-holder
writer=$name-writer
egress=$name-egress
marker=.g5-write-probe-$nonce
[[ ! -e $root && ! -L $root ]] || fail 'worktree already exists'

cleanup() {
  local registered listed volumes volume container rc=0
  for container in "$name" "$writer" "$holder"; do
    listed=$("${docker[@]}" ps -aq --no-trunc --filter "name=^/$container$" </dev/null) || rc=1
    if [[ -n $listed ]]; then
      "${docker[@]}" container rm --force "$container" </dev/null >/dev/null || rc=1
    fi
    listed=$("${docker[@]}" ps -aq --no-trunc --filter "name=^/$container$" </dev/null) || rc=1
    [[ -z $listed ]] || rc=1
  done
  volumes=$("${docker[@]}" volume ls -q </dev/null) || rc=1
  for volume in "$credential" "$egress"; do
    if grep -qxF "$volume" <<<"$volumes"; then
      "${docker[@]}" volume rm "$volume" </dev/null >/dev/null || rc=1
    fi
  done
  volumes=$("${docker[@]}" volume ls -q </dev/null) || rc=1
  if grep -qxF -e "$credential" -e "$egress" <<<"$volumes"; then rc=1; fi
  registered=$("${runtime[@]}" git -C "$repository" worktree list --porcelain) || rc=1
  if [[ -e $root || -L $root ]] || grep -qxF "worktree $root" <<<"$registered"; then
    "${runtime[@]}" git -C "$repository" worktree remove --force "$root" || rc=1
  fi
  registered=$("${runtime[@]}" git -C "$repository" worktree list --porcelain) || rc=1
  [[ ! -e $root && ! -L $root ]] || rc=1
  if grep -qxF "worktree $root" <<<"$registered"; then rc=1; fi
  return "$rc"
}
trap 'rc=$?; cleanup || rc=1; exit "$rc"' EXIT
trap 'exit 130' INT TERM HUP

# Match pilot Git allocation and inherited ACL with runtime's 077 umask.
# shellcheck disable=SC2016 # The runtime shell receives these paths as arguments.
"${runtime[@]}" /bin/bash -c 'umask 077; exec git -C "$1" worktree add --detach "$2" "$3"' -- "$repository" "$root" "$base" >&2
[[ $(stat -f '%Su:%Lp' "$root") == gogo-runtime:700 ]] || fail 'unexpected host worktree custody'
"${docker[@]}" volume create --driver local --opt type=tmpfs --opt device=tmpfs \
  --opt o=nosuid,nodev,noexec,size=1048576 "$credential" </dev/null >/dev/null
"${docker[@]}" volume create "$egress" </dev/null >/dev/null
controls=(--read-only --cap-drop=ALL --security-opt=no-new-privileges:true
  --cpus=1 --pids-limit=64 --ulimit=nofile=256:256 --log-driver=none --pull=never --network=none)
entry=(--disable-warning=ExperimentalWarning --experimental-strip-types /opt/agent/container-entry.ts)
login_mount="type=volume,src=$credential,dst=/run/turn-login"
"${docker[@]}" run --detach --name "$holder" "${controls[@]}" --user 10001:10001 \
  --mount "$login_mount,readonly,volume-nocopy" --entrypoint node "$image" "${entry[@]}" credential-hold </dev/null >/dev/null
printf '%s\n' "$nonce" | "${docker[@]}" run --interactive --name "$writer" "${controls[@]}" --user 0:0 --cap-add=CHOWN \
  --mount "$login_mount,volume-nocopy" --entrypoint node "$image" "${entry[@]}" credential-write provider-auth colima
# Use only the nonce in the login volume. The empty egress volume stays disconnected.
# shellcheck disable=SC2016 # The guest shell receives the marker name and nonce as arguments.
"${docker[@]}" run --init --name "$name" "${controls[@]}" --memory=512m \
  --user "$builder_user" --workdir /repo \
  --tmpfs "/run/g5:rw,nosuid,nodev,noexec,uid=$uid,gid=$gid,mode=0700,size=1m" \
  --tmpfs "/scratch:rw,nosuid,nodev,noexec,uid=$uid,gid=$gid,mode=0700,size=256m" \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m \
  --mount "type=bind,src=$root,dst=/repo" \
  --mount "$login_mount,readonly,volume-nocopy" \
  --mount "type=volume,src=$egress,dst=/run/egress,readonly,volume-nocopy" \
  --entrypoint /bin/sh "$image" -ec \
  '[ "$(id -u):$(id -g)" = "$1" ]
   [ "$(stat -c "%u:%g:%a" .)" = "$1:700" ]
   marker=$2; nonce=$3; shift 3
   node "$@" credential-probe provider-auth colima >/dev/null
   umask 077
   set -C
   printf "%s\n" "$nonce" > "$marker"' -- "$builder_user" "$marker" "$nonce" "${entry[@]}" </dev/null
[[ -f $root/$marker && ! -L $root/$marker ]] || fail 'guest marker missing'
printf '%s\n' "$nonce" | "${runtime[@]}" cmp -s - "$root/$marker" || fail 'guest bytes mismatch'
printf '%s\n' "$nonce" | sudo -Hu gogo-exec cmp -s - "$root/$marker" || fail 'publisher cannot read guest bytes'

cleanup || fail 'cleanup unconfirmed'
trap - EXIT
printf '{"sha":"%s","daemon":"%s","image":"%s","uid":%s,"gid":%s,"cmp":"match","cleanup":"verified"}\n' \
  "$sha" "$daemon" "$image" "$uid" "$gid"
