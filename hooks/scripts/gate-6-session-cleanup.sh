#!/bin/bash
# gate-6-session-cleanup.sh — Session end cleanup
#
# SessionEnd: Delete taint logs and temp files.
set -euo pipefail

source "$(dirname "$0")/lib/common.sh"
source "$(dirname "$0")/lib/taint.sh"

INPUT=$(cat)
load_config
is_gate_disabled "gate6" && exit 0

SESSION_ID=$(echo "$INPUT" | jq -r '.session_id // empty' 2>/dev/null)

if [ -n "$SESSION_ID" ]; then
  TAINT_DIR="/tmp/credential-guard-${SESSION_ID}"
fi

taint_cleanup

exit 0
