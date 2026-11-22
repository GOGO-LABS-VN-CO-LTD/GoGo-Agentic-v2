#!/usr/bin/env bash
# GOGO-82 PR 3: reads package.json + package-lock.json of one commit (e.g. a dependency PR head) as blobs.
# Usage: extra-lock.sh <40-hex-sha> <dest-dir>   (env GH_TOKEN, GITHUB_REPOSITORY)
# No checkout, no worktree, no scripts: the two blobs become data for the npm cache, checked by lock.ts.
set -euo pipefail
umask 077
sha=${1:-}
dest=${2:-}
[[ $sha =~ ^[0-9a-f]{40}$ ]] || { echo '::error::extra_lock_sha must be a full 40-character lowercase commit SHA'; exit 1; }
[[ -n $dest && -n ${GH_TOKEN:-} && $GITHUB_REPOSITORY =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo '::error::missing arguments'; exit 1; }
git_dir=$(mktemp -d)
trap 'rm -rf "$git_dir"' EXIT
auth=$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)
echo "::add-mask::$auth"
git init --quiet --bare "$git_dir"
# The header travels in the environment, never in argv or a config file.
GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.https://github.com/.extraheader GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $auth" \
  git -C "$git_dir" -c http.followRedirects=false -c fetch.fsckObjects=true fetch --quiet --no-tags --depth=1 \
  "https://github.com/$GITHUB_REPOSITORY.git" "$sha"
mkdir -p "$dest"
for file in package.json package-lock.json; do
  [[ $(git -C "$git_dir" cat-file -t "$sha:$file") == blob ]] || { echo "::error::$file is not a blob at $sha"; exit 1; }
  (( $(git -C "$git_dir" cat-file -s "$sha:$file") <= 16777216 )) || { echo "::error::$file is larger than 16 MiB"; exit 1; }
  git -C "$git_dir" show "$sha:$file" > "$dest/$file"
done
printf '%s\n' "$sha" > "$dest/commit"
chmod 0644 "$dest"/package.json "$dest"/package-lock.json "$dest/commit"
echo "extra lockfile sha256 $(sha256sum "$dest/package-lock.json" | cut -d' ' -f1) from $sha"
