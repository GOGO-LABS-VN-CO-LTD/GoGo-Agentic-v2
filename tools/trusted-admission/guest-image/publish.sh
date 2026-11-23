#!/usr/bin/env bash
# GOGO-82 PR 3: uploads the self-accepted qcow2 to the public R2 bucket under an immutable key.
# Usage: publish.sh <out-dir>   (env R2_ACCOUNT_ID R2_ACCESS_KEY_ID R2_SECRET_ACCESS_KEY R2_BUCKET GUEST_IMAGE_BASE_URL)
# Without the Owner's guest-image-publish secrets the upload is skipped and the run says so; the build and
# self-acceptance evidence stay valid, but no qcow2 leaves the runner.
set -euo pipefail
out=$1
evidence="$out/evidence"
image="$out/guest.qcow2"
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
# node, not jq: the workflow sets up Node and the CI check container has no jq. Values travel in env, never in code.
json_field() { FILE=$1 FIELD=$2 node -e 'const v = JSON.parse(require("node:fs").readFileSync(process.env.FILE, "utf8"))[process.env.FIELD]; if (typeof v !== "string") process.exit(1); process.stdout.write(v);'; }
write_publish() {
  KEY=$key SHA=$sha node -e '
    const [file, uploaded, extra] = process.argv.slice(1);
    const record = uploaded === "false"
      ? { uploaded: false, reason: "secrets absent", missing: extra.split(" "), key: process.env.KEY, sha256: process.env.SHA }
      : { uploaded: true, object: uploaded, key: process.env.KEY, sha256: process.env.SHA, publicCheck: { http: 200, redirect: false, sha256Match: true } };
    require("node:fs").writeFileSync(file, JSON.stringify(record, null, 2) + "\n");' "$evidence/publish.json" "$@"
}
key=$(json_field "$evidence/build.json" key)
sha=$(json_field "$evidence/build.json" sha256)
[[ $key =~ ^admission-guest-[0-9]{8}-[0-9a-f]{12}\.qcow2$ && ${key:25:12} == "${sha:0:12}" ]] || { echo '::error::invalid object key'; exit 1; }

missing=()
for name in R2_ACCOUNT_ID R2_ACCESS_KEY_ID R2_SECRET_ACCESS_KEY R2_BUCKET GUEST_IMAGE_BASE_URL; do
  [[ -n ${!name:-} ]] || missing+=("$name")
done
if (( ${#missing[@]} )); then
  echo "::notice title=qcow2 NOT uploaded::guest-image-publish secrets absent (${missing[*]}). Build and self-acceptance ran; the image was discarded with the runner."
  # shellcheck disable=SC2016 # backticks are Markdown
  printf '\n**qcow2 NOT uploaded**: secrets absent (%s). Key would be `%s`, sha256 `%s`.\n' "${missing[*]}" "$key" "$sha" >> "$summary"
  write_publish false "${missing[*]}"
  exit 0
fi
[[ $(sha256sum "$image" | cut -d' ' -f1) == "$sha" ]] || { echo '::error::qcow2 changed after the build'; exit 1; }
[[ $GUEST_IMAGE_BASE_URL =~ ^https://[^/@]+(/[^?#@]*)?$ ]] || { echo '::error::GUEST_IMAGE_BASE_URL must be an https URL without userinfo'; exit 1; }

export AWS_ACCESS_KEY_ID=$R2_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY=$R2_SECRET_ACCESS_KEY AWS_DEFAULT_REGION=auto \
  AWS_REQUEST_CHECKSUM_CALCULATION=when_required AWS_RESPONSE_CHECKSUM_VALIDATION=when_required \
  AWS_EC2_METADATA_DISABLED=true AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
s3=(aws s3api --endpoint-url "https://$R2_ACCOUNT_ID.r2.cloudflarestorage.com" --no-cli-pager)

# Never overwrite: an existing key is either this exact image (already published) or a refusal.
set +e
head=$("${s3[@]}" head-object --bucket "$R2_BUCKET" --key "$key" --output json 2>"$RUNNER_TEMP/head.err")
head_exit=$?
set -e
if (( head_exit == 0 )); then
  stored=$(HEAD_JSON=$head node -e 'const m = JSON.parse(process.env.HEAD_JSON).Metadata; process.stdout.write(String((m && m.sha256) || ""));')
  if [[ $stored == "$sha" ]]; then
    echo "::notice::$key already holds this image; not uploaded again"
    uploaded=existing
  else
    echo "::error::$key already exists with different content; refusing to overwrite"; exit 1
  fi
elif grep -Eq '\(404\)|Not Found' "$RUNNER_TEMP/head.err"; then
  # If-None-Match makes the store refuse the write if another writer created the key since the HEAD.
  "${s3[@]}" put-object --bucket "$R2_BUCKET" --key "$key" --body "$image" --if-none-match '*' \
    --content-type application/octet-stream --metadata "sha256=$sha" --output json > /dev/null
  uploaded=new
else
  echo '::error::HEAD on the object key failed for a reason other than 404'; exit 1
fi

# B6: the public URL answers 200 directly (no redirect, as the executor's curl requires) with the same bytes.
headers=$(mktemp)
public_sha=$(curl --fail --silent --show-error --proto '=https' --max-filesize 4294967296 --max-time 900 \
  --dump-header "$headers" --output - --url "${GUEST_IMAGE_BASE_URL%/}/$key" | sha256sum | cut -d' ' -f1) ||
  { echo '::error::public URL download failed'; exit 1; }
code=$(tr -d '\r' < "$headers" | awk 'NR == 1 { print $2 }')
[[ $code == 200 && $public_sha == "$sha" ]] || { echo "::error::public URL check failed (HTTP $code, sha256 match: $([[ $public_sha == "$sha" ]] && echo yes || echo no))"; exit 1; }
write_publish "$uploaded"
# shellcheck disable=SC2016 # backticks are Markdown
printf '\n**qcow2 uploaded** (%s): key `%s`, sha256 `%s`; public URL = GUEST_IMAGE_BASE_URL + key answered 200 without redirect, sha256 matched.\n' \
  "$uploaded" "$key" "$sha" >> "$summary"
