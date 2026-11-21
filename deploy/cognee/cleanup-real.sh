#!/usr/bin/env bash
set -euo pipefail
project=${1:?missing project name}
[[ "$project" =~ ^brain-real-[0-9]+-[0-9]+$ ]]
control=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)

suite=$(docker container ls -aq --filter "label=com.docker.compose.project=$project" --filter "name=^/${project}-suite$")
if [[ -n "$suite" ]]; then
  [[ "$suite" =~ ^[a-f0-9]{12,64}$ ]]
  docker rm -f "$suite"
fi
# Compose excludes the external, read-only model cache from down --volumes.
docker compose --env-file /dev/null --project-name "$project" --file "$control/compose.yml" \
  --file "$control/brain-real.dependencies.yml" down --volumes --timeout 10
