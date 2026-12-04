#!/bin/sh
set -eu

verify_preload() {
  case "$1" in /*) ;; *) return 1 ;; esac
  case "$2" in ''|*[!0-9a-f]*) return 1 ;; esac
  [ "${#2}" -eq 64 ] && [ -f "$1" ] && [ ! -L "$1" ] || return 1
  # Import the same physical path that was hashed.
  parent=${1%/*}
  physical=$(CDPATH= cd -P -- "${parent:-/}" && pwd -P) || return 1
  checked_preload=${physical%/}/${1##*/}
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
if [ -n "${G5_DISPATCH_SERVICES:-}${G5_DISPATCH_SERVICES_SHA256:-}" ]; then
  if ! verify_preload "${G5_DISPATCH_SERVICES:-}" "${G5_DISPATCH_SERVICES_SHA256:-}"; then
    echo 'BLOCKED dispatch_services_pin' >&2
    exit 1
  fi
  export G5_DISPATCH_SERVICES="$checked_preload"
fi
if [ "${1:-}" = cancel-attempt ]; then
  unset G5_DISPATCH_SERVICES
fi
unset NODE_OPTIONS
exec node --import tsx --import ./tools/g5-pilot-host-preload.ts tools/g5-pilot.ts "$@"
