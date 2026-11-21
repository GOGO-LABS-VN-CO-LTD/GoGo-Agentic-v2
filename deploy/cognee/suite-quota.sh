#!/usr/bin/env bash
# Poll the suite's only writable host directory (/work). On a size or entry
# breach, or when any part of it cannot be measured, record the reason outside
# /work and stop the suite container. The bound is soft by one poll interval;
# the container's per-file fsize ulimit limits each write inside that window.
set -uo pipefail
runtime=${1:?} marker=${2:?} suite=${3:?} max_kib=${4:?} max_entries=${5:?} interval=${6:-1}
breach() {
  printf '%s\n' "$1" > "$marker"
  for _ in 1 2 3 4 5; do
    docker kill "$suite" >/dev/null 2>&1 && break
    sleep 1
  done
  exit 0
}
# A file removed mid-walk makes one measurement fail; two failures in a row
# (an entry that stays unreadable) count as a breach.
failed=0
while :; do
  if usage=$(du -sk -- "$runtime" 2>/dev/null) && entries=$(find "$runtime" 2>/dev/null | wc -l); then
    failed=0
    kib=${usage%%[!0-9]*}
    [[ -n "$kib" ]] && (( kib <= max_kib )) || breach size
    (( entries <= max_entries )) || breach entries
  else
    (( ++failed < 2 )) || breach unreadable
  fi
  sleep "$interval"
done
