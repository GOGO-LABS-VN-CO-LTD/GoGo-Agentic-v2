#!/usr/bin/env bash
# Export exactly what `git archive` yields for the candidate and require the
# Lane B suite files in that export. Hosted preflight and the Mac mini driver
# both call this script, so export-ignore or export-subst attributes in the
# candidate tree cannot pass one check and fail the other.
set -euo pipefail
candidate=${1:?missing candidate checkout}
sha=${2:?missing candidate tree-ish}
dest=${3:?missing export directory}
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { printf '%s\n' 'BLOCKED: Candidate SHA is not a full object name.' >&2; exit 1; }
[[ -d "$dest" && ! -L "$dest" && -z $(ls -A "$dest") ]] ||
  { printf '%s\n' 'BLOCKED: Candidate export needs a fresh directory.' >&2; exit 1; }
git -C "$candidate" archive "$sha" | tar -x -C "$dest"
for path in test/brain-real/{matrix.test,provider,registry}.ts; do
  if [[ ! -f "$dest/$path" || -L "$dest/$path" ]]; then
    printf 'BLOCKED: Candidate is missing a regular suite file (%s).\n' "$path" >&2
    exit 1
  fi
done
