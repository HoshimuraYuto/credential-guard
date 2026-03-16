#!/bin/bash
# gate-5-output-scan.sh — Scan Bash command output for secrets
#
# PostToolUse: Bash
# When command output contains secrets, injects a warning via
# additionalContext and records taint.
#
# Especially targets output of printenv, env, cat /proc/*/environ.
set -euo pipefail

HOOK_EVENT="PostToolUse"
source "$(dirname "$0")/lib/common.sh"
source "$(dirname "$0")/lib/entropy.sh"
source "$(dirname "$0")/lib/content-scanner.sh"
source "$(dirname "$0")/lib/taint.sh"

INPUT=$(cat)
load_config
is_gate_disabled "gate5" && exit 0

CONTENT=$(echo "$INPUT" | jq -r '.tool_result // empty' 2>/dev/null)
COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // empty' 2>/dev/null)
SESSION_ID=$(echo "$INPUT" | jq -r '.session_id // empty' 2>/dev/null)

[ -z "$CONTENT" ] && exit 0

# Get action based on mode
ACTION=$(get_action "content_warn" "$MODE")
[ "$ACTION" = "pass" ] && exit 0

# Scan content
detection=$(scan_content "$CONTENT" 2>/dev/null || true)

if [ -n "$detection" ]; then
  desc=$(describe_detection "$detection")
  cmd_summary="${COMMAND:0:80}"

  # Record taint
  if [ -n "$SESSION_ID" ]; then
    TAINT_DIR="/tmp/credential-guard-${SESSION_ID}"
    snippet_hash=$(hash_detection "$detection")
    taint_record "BASH:${cmd_summary}" "OUTPUT" "$snippet_hash"
  fi

  if [ "$ACTION" = "deny" ]; then
    deny "Secret ($desc) detected in command output. Do not use this output."
  fi

  # warn: inject warning via additionalContext
  post_warn "⚠️ Secret ($desc) detected in command output. Do not send this value externally or include it in output."
fi

exit 0
