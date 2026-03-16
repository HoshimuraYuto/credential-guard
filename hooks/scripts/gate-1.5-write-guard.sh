#!/bin/bash
# gate-1.5-write-guard.sh — Guard Write/Edit operations
#
# PreToolUse: Write|Edit
# Prevents:
#   - Overwriting credential-guard config (config poisoning)
#   - Writing scripts containing network commands + secret references (script injection)
set -euo pipefail

HOOK_EVENT="PreToolUse"
source "$(dirname "$0")/lib/common.sh"

INPUT=$(cat)
load_config
is_gate_disabled "gate1.5" && exit 0

# Determine file path and content based on tool type
TOOL_NAME=$(echo "$INPUT" | jq -r '.tool_name // empty' 2>/dev/null)
FILE_PATH=$(echo "$INPUT" | jq -r '.tool_input.file_path // empty' 2>/dev/null)

if [ "$TOOL_NAME" = "Write" ]; then
  CONTENT=$(echo "$INPUT" | jq -r '.tool_input.content // empty' 2>/dev/null)
elif [ "$TOOL_NAME" = "Edit" ]; then
  CONTENT=$(echo "$INPUT" | jq -r '.tool_input.new_string // empty' 2>/dev/null)
else
  # Fallback: try both
  CONTENT=$(echo "$INPUT" | jq -r '.tool_input.content // .tool_input.new_string // empty' 2>/dev/null)
fi

[ -z "$FILE_PATH" ] && exit 0

# 1) Protect credential-guard plugin files from tampering
#    Config, hook scripts, pattern files — all must be immutable at runtime
if echo "$FILE_PATH" | grep -qF "credential-guard.json"; then
  deny "Modification of credential-guard configuration is not allowed"
fi
if echo "$FILE_PATH" | grep -qF "credential-guard/hooks/"; then
  deny "Modification of credential-guard hook scripts/patterns is not allowed"
fi

# 2) Detect script injection: network commands + secret references in written content
if [ -n "$CONTENT" ]; then
  NET_CMD="\\b($(build_regex "$PATTERNS_DIR/network-commands.txt"))\\b"
  SECRET_REF="($(build_regex "$PATTERNS_DIR/secret-patterns.txt"))"

  if echo "$CONTENT" | grep -qiE "$NET_CMD" && echo "$CONTENT" | grep -qiE "$SECRET_REF"; then
    ask "Written content contains network commands + secret references (possible script injection)"
  fi
fi

exit 0
