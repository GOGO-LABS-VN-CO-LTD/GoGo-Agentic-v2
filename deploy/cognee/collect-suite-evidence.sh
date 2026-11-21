#!/usr/bin/env bash
# Copy the two validator inputs from the still-mounted tmpfs. Open each file
# once so a concurrent rename cannot substitute a link between check and read.
set -euo pipefail
suite=${1:?missing suite container}
dest=${2:?missing evidence staging directory}

collect() {
  local name=$1 limit=$2
  docker exec -i --workdir /work "$suite" node --input-type=commonjs - "$name" "$limit" <<'NODE' |
const fs = require('node:fs');
const [name, limitText] = process.argv.slice(2);
const limit = Number(limitText);
let fd;
try {
  fd = fs.openSync(name, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
} catch (err) {
  if (err.code === 'ENOENT' && name === 'rebuild-time.json') process.exit(0);
  process.exit(1);
}
const info = fs.fstatSync(fd);
if (!info.isFile() || info.nlink !== 1 || info.size < 1 || info.size > limit) process.exit(1);
const buffer = Buffer.alloc(info.size + 1);
let used = 0;
while (used < buffer.length) {
  const count = fs.readSync(fd, buffer, used, buffer.length - used);
  if (!count) break;
  used += count;
}
if (used !== info.size) process.exit(1);
process.stdout.write(buffer.subarray(0, used));
NODE
    head -c "$((limit + 1))" > "$dest/$name"
  (( $(wc -c < "$dest/$name") <= limit ))
}

collect receipts.jsonl 262144
[[ -s "$dest/receipts.jsonl" ]]
collect rebuild-time.json 2048
# The validator permits absent rebuild timing on some failed matrix runs.
[[ -s "$dest/rebuild-time.json" ]] || rm "$dest/rebuild-time.json"
