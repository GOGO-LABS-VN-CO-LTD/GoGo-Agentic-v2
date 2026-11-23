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
# Keep the archive outside the extraction directory. The driver owns its parent
# scratch directory and can purge it even if this helper is interrupted.
archive=$(mktemp "${dest%/}.archive.XXXXXXXX")
trap 'rm -f -- "$archive"' EXIT
git -C "$candidate" archive --format=tar "$sha" > "$archive"
tar -xf "$archive" -C "$dest"
control=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
contract=$(python3 -IB "$control/cops.py" select "$control/contract-policy.json") || {
  printf '%s\n' 'BLOCKED: Trusted control contract selection failed.' >&2
  exit 1
}
required=(test/brain-real/{matrix.test,provider,registry}.ts)
if [[ "$contract" == a3-rev2 ]]; then
  required+=(test/brain-real/{a3-candidate,a3-live}.ts)
fi
for path in "${required[@]}"; do
  if ! listing=$(LC_ALL=C tar -tvf "$archive" -- "$path" 2>/dev/null) ||
     [[ "$listing" != -* || -L "$dest/test" || -L "$dest/test/brain-real" || -L "$dest/$path" || ! -f "$dest/$path" ]]; then
    printf 'BLOCKED: Candidate is missing a regular suite file (%s).\n' "$path" >&2
    exit 1
  fi
done
