#!/bin/bash
# gate-4-content-scan.sh — Scan Read/Grep results for secrets
#
# PostToolUse: Read|Grep
# When file content contains secrets, injects a warning via
# additionalContext and records taint.
#
# Important: Content is already in Claude's context.
# It cannot be retracted, but warnings tell Claude "do not use it."
set -euo pipefail

HOOK_EVENT="PostToolUse"
source "$(dirname "$0")/lib/common.sh"
source "$(dirname "$0")/lib/entropy.sh"
source "$(dirname "$0")/lib/content-scanner.sh"
source "$(dirname "$0")/lib/taint.sh"

INPUT=$(cat)
load_config
is_gate_disabled "gate4" && exit 0

TOOL_NAME=$(echo "$INPUT" | jq -r '.tool_name // empty' 2>/dev/null)
CONTENT=$(echo "$INPUT" | jq -r '.tool_result // empty' 2>/dev/null)
FILE_PATH=$(echo "$INPUT" | jq -r '.tool_input.file_path // .tool_input.path // empty' 2>/dev/null)
SESSION_ID=$(echo "$INPUT" | jq -r '.session_id // empty' 2>/dev/null)

[ -z "$CONTENT" ] && exit 0

# Get action based on mode
ACTION=$(get_action "content_warn" "$MODE")
[ "$ACTION" = "pass" ] && exit 0

# Scan content
detection=$(scan_content "$CONTENT" 2>/dev/null || true)

if [ -n "$detection" ]; then
  desc=$(describe_detection "$detection")
  source_path="${FILE_PATH:-unknown}"

  # Record taint
  if [ -n "$SESSION_ID" ]; then
    TAINT_DIR="/tmp/credential-guard-${SESSION_ID}"
    snippet_hash=$(hash_detection "$detection")
    taint_record "$source_path" "READ" "$snippet_hash"
  fi

  if [ "$ACTION" = "deny" ]; then
    deny "Secret ($desc) detected in file content. Do not use this file's content."
  fi

  # warn: inject warning via additionalContext
  post_warn "⚠️ Secret ($desc) detected in file ($source_path). Do not send this value externally or include it in output."
fi

exit 0
