#!/bin/sh
set -eu

verify_preload() {
  case "$1" in /*) ;; *) return 1 ;; esac
  case "$2" in ''|*[!0-9a-f]*) return 1 ;; esac
  [ "${#2}" -eq 64 ] && [ -f "$1" ] && [ ! -L "$1" ] || return 1
  checksum=$(/usr/bin/shasum -a 256 < "$1") || return 1
  [ "${checksum%% *}" = "$2" ]
}

# Run from the independently verified release. Both preloads and their imports
# must live in protected release directories before their pins are checked.
preload=${G5_DISPATCH_PRELOAD:-}
if ! verify_preload "$preload" "${G5_DISPATCH_PRELOAD_SHA256:-}"; then
  echo 'BLOCKED dispatch_preload_pin' >&2
  exit 1
fi
if [ -n "${G5_DISPATCH_SERVICES:-}${G5_DISPATCH_SERVICES_SHA256:-}" ]; then
  if ! verify_preload "${G5_DISPATCH_SERVICES:-}" "${G5_DISPATCH_SERVICES_SHA256:-}"; then
    echo 'BLOCKED dispatch_services_pin' >&2
    exit 1
  fi
  if [ "${1:-}" = cancel-attempt ]; then
    set -- tools/g5-pilot.ts "$@"
  else
    set -- --import "$G5_DISPATCH_SERVICES" tools/g5-pilot.ts "$@"
  fi
else
  set -- tools/g5-pilot.ts "$@"
fi
unset NODE_OPTIONS
exec node --import tsx --import "$preload" "$@"
