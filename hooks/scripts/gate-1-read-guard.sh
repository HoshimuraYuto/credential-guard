#!/bin/bash
# gate-1-read-guard.sh — Guard Read/Grep access to secret files
#
# PreToolUse: Read|Grep
# Pattern files:
#   patterns/secret-patterns.txt        — Secret file name patterns
#   patterns/grep-sensitive-patterns.txt — Sensitive grep search patterns
set -euo pipefail

HOOK_EVENT="PreToolUse"
source "$(dirname "$0")/lib/common.sh"

INPUT=$(cat)
load_config
is_gate_disabled "gate1" && exit 0

# Read → file_path, Grep → path, glob, pattern
FILE_PATH=$(echo "$INPUT" | jq -r '.tool_input.file_path // .tool_input.path // empty' 2>/dev/null)
GREP_GLOB=$(echo "$INPUT" | jq -r '.tool_input.glob // empty' 2>/dev/null)
GREP_PATTERN=$(echo "$INPUT" | jq -r '.tool_input.pattern // empty' 2>/dev/null)
SESSION_ID=$(echo "$INPUT" | jq -r '.session_id // empty' 2>/dev/null)

# Build regex from pattern files
SECRET_REGEX=$(build_regex "$PATTERNS_DIR/secret-patterns.txt")
SENSITIVE_GREP_REGEX=$(build_regex "$PATTERNS_DIR/grep-sensitive-patterns.txt")

# Get action based on mode
ACTION=$(get_action "read" "$MODE")

respond() {
  local reason="$1"
  case "$ACTION" in
    deny) deny "$reason" ;;
    pass) exit 0 ;;
    *)    warn "$reason" ;;
  esac
}

# ──────────────────────────────────────────────
# Grep: inspect glob pattern
# ──────────────────────────────────────────────
if [ -n "$GREP_GLOB" ]; then
  if echo "$GREP_GLOB" | grep -qiE "$SECRET_REGEX"; then
    respond "Search pattern targeting secret files: $GREP_GLOB"
  fi
fi

# ──────────────────────────────────────────────
# Grep: check if search pattern looks for secrets
# ──────────────────────────────────────────────
if [ -n "$GREP_PATTERN" ]; then
  if echo "$GREP_PATTERN" | grep -qiE "$SENSITIVE_GREP_REGEX"; then
    respond "Search pattern looking for secrets: $GREP_PATTERN"
  fi
fi

# ──────────────────────────────────────────────
# File path inspection
# ──────────────────────────────────────────────
[ -z "$FILE_PATH" ] && exit 0

basename=$(basename "$FILE_PATH")
lower_base=$(echo "$basename" | tr '[:upper:]' '[:lower:]')
lower_path=$(echo "$FILE_PATH" | tr '[:upper:]' '[:lower:]')

# Safe templates — skip
case "$lower_base" in
  .env.example | .env.sample | .env.template) exit 0 ;;
esac

# Safe files in SSH directory — skip
case "$lower_path" in
  */.ssh/*)
    case "$lower_base" in
      config | known_hosts | *.pub | authorized_keys) exit 0 ;;
    esac
    ;;
esac

# Pattern-based inspection (with custom allow check)
if echo "$lower_base" | grep -qiE "$SECRET_REGEX" || echo "$lower_path" | grep -qiE "$SECRET_REGEX"; then
  # Check if file path is explicitly allowed by user config
  if ! is_custom_allowed "$PATTERNS_DIR/secret-patterns.txt" "$FILE_PATH"; then
    respond "Possible secret file: $basename"
  fi
fi

exit 0
