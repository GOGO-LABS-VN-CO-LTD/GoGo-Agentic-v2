#!/bin/sh
set +x
set -eu
umask 077
export LC_ALL=C
export PYTHONDONTWRITEBYTECODE=1
exec python3 -I "$(dirname "$0")/gate0.py" "$@"
