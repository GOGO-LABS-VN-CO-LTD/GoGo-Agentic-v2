#!/bin/sh
# Mini: umask 077, then propose CONFIG SOURCE SOURCE_DIGEST RECEIPT [PRIOR_RECEIPT] > TO_PROPOSAL
# MacBook: review TO_PROPOSAL
# Mini: install CONFIG SOURCE SOURCE_DIGEST RECEIPT APPROVED_TO_DIGEST [PRIOR_RECEIPT]
set -eu
release=$(CDPATH= cd -P -- "$(dirname -- "$0")/../../.." && pwd -P)
cd "$release"
unset NODE_OPTIONS NODE_PATH
exec node --import tsx deploy/g5/host/g5-custody-to.ts "$@"
