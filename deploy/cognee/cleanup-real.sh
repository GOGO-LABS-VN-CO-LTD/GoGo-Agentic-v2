#!/usr/bin/env bash
# Remove one brain-real test project. With an evidence directory as the second
# argument, also purge the driver's candidate scratch there, so a driver killed
# before its own cleanup cannot leave candidate data on the runner.
set -uo pipefail
project=${1:?missing project name}
[[ "$project" =~ ^brain-real-[0-9]+-[0-9]+$ ]] || exit 1
control=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
status=0

if suite=$(docker container ls -aq --filter "label=com.docker.compose.project=$project" --filter "name=^/${project}-suite$"); then
  if [[ -n "$suite" ]]; then
    if [[ "$suite" =~ ^[a-f0-9]{12,64}$ ]]; then
      docker rm -f "$suite" || status=1
    else
      status=1
    fi
  fi
else
  status=1
fi
# Compose excludes the external, read-only model cache from down --volumes.
docker compose --env-file /dev/null --project-name "$project" --file "$control/compose.yml" \
  --file "$control/brain-real.dependencies.yml" down --volumes --timeout 10 || status=1
if [[ -n "${2:-}" ]]; then
  bash "$control/cleanup-scratch.sh" "$2" || status=1
fi
exit "$status"
