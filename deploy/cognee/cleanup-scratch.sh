#!/usr/bin/env bash
# Remove the driver's candidate scratch (.working.*) under one evidence
# directory whatever modes the suite left inside it. Exit 1 if any remains.
set -uo pipefail
root=${1:?missing evidence directory}
if [[ "$root" != /* || -L "$root" ]]; then
  printf '%s\n' 'BLOCKED: scratch root must be an absolute directory path.' >&2
  exit 1
fi
[[ -d "$root" ]] || exit 0
shopt -s nullglob
for entry in "$root"/.working.*; do
  # A directory that is unreadable when traversal reaches it may hide another
  # one; each pass unlocks at least one more level. find never follows symlinks.
  for _ in {1..32}; do
    if [[ -d "$entry" && ! -L "$entry" ]]; then
      chmod u+rwx -- "$entry" 2>/dev/null
      find "$entry" -type d ! -perm -700 -exec chmod u+rwx {} \; 2>/dev/null
    fi
    rm -rf -- "$entry" 2>/dev/null
    [[ -e "$entry" || -L "$entry" ]] || break
  done
done
left=("$root"/.working.*)
if (( ${#left[@]} > 0 )); then
  printf 'BLOCKED: candidate scratch data remains under %s.\n' "$root" >&2
  exit 1
fi
