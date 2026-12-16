#!/bin/sh
set -eu

release=$(CDPATH= cd -P -- "$(dirname -- "$0")/../../.." && pwd -P)
if [ "$(pwd -P)" != "$release" ] || [ -L "$0" ]; then
  echo 'BLOCKED dispatch_release_root' >&2
  exit 1
fi

verify_preload() {
  case "$1" in /*) ;; *) return 1 ;; esac
  case "$2" in ''|*[!0-9a-f]*) return 1 ;; esac
  [ "${#2}" -eq 64 ] && [ -f "$1" ] && [ ! -L "$1" ] || return 1
  # Import the same physical path that was hashed.
  parent=${1%/*}
  physical=$(CDPATH= cd -P -- "${parent:-/}" && pwd -P) || return 1
  checked_preload=${physical%/}/${1##*/}
  case "$checked_preload" in "$release"/*) ;; *) return 1 ;; esac
  [ -f "$checked_preload" ] && [ ! -L "$checked_preload" ] || return 1
  checksum=$(/usr/bin/shasum -a 256 < "$checked_preload") || return 1
  [ "${checksum%% *}" = "$2" ]
}

# Run from the independently verified release. Both preloads and their imports
# must live in protected release directories before their pins are checked.
preload=${G5_DISPATCH_PRELOAD:-}
if ! verify_preload "$preload" "${G5_DISPATCH_PRELOAD_SHA256:-}"; then
  echo 'BLOCKED dispatch_preload_pin' >&2
  exit 1
fi
export G5_DISPATCH_PRELOAD="$checked_preload"
case "${1:-}" in
  cancel-attempt|close-preplan-goal|close-window|relay-notices|reissue-caller-grants|route-change) unset G5_DISPATCH_SERVICES G5_DISPATCH_SERVICES_SHA256 ;;
esac
if [ -n "${G5_DISPATCH_SERVICES:-}${G5_DISPATCH_SERVICES_SHA256:-}" ]; then
  if ! verify_preload "${G5_DISPATCH_SERVICES:-}" "${G5_DISPATCH_SERVICES_SHA256:-}"; then
    echo 'BLOCKED dispatch_services_pin' >&2
    exit 1
  fi
  export G5_DISPATCH_SERVICES="$checked_preload"
fi
if [ -L tools ] || [ -L tools/g5-pilot-host-preload.ts ] || [ ! -f tools/g5-pilot-host-preload.ts ]; then
  echo 'BLOCKED dispatch_release_dependency' >&2
  exit 1
fi
unset NODE_OPTIONS NODE_PATH
exec node --import ./tools/g5-pilot-host-preload.ts tools/g5-pilot.ts "$@"
