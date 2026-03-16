#!/bin/bash
# lib/common.sh — credential-guard shared functions
#
# Sourced by all gate scripts.
# Provides PATH setup, path resolution, config loading, response generation, pattern building.

export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"

# -- Path resolution --
LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPTS_DIR="$(cd "$LIB_DIR/.." && pwd)"
PATTERNS_DIR="$(cd "$SCRIPTS_DIR/../patterns" && pwd)"

# -- Mode definition table --
#          read  exfil  copy  unknown  content_warn
# balanced  ask   deny   ask   pass     warn
# strict    ask   deny   deny  ask      warn
# paranoid  deny  deny   deny  deny     deny

# -- Config --

load_config() {
  local config_file="${CLAUDE_PROJECT_DIR:-.}/.claude/credential-guard.json"
  if [ -f "$config_file" ]; then
    CONFIG_JSON=$(cat "$config_file")
  else
    CONFIG_JSON='{}'
  fi
  MODE=$(get_mode)
}

# Check if a gate is disabled via config
# Usage: is_gate_disabled "gate2" && exit 0
is_gate_disabled() {
  local gate="$1"
  echo "${CONFIG_JSON:-{\}}" | jq -e --arg g "$gate" '.disabled_gates[]? | select(. == $g)' >/dev/null 2>&1
}

get_mode() {
  local mode
  mode=$(echo "${CONFIG_JSON:-{\}}" | jq -r '.mode // "balanced"' 2>/dev/null)
  case "$mode" in
    balanced|strict|paranoid) echo "$mode" ;;
    *) echo "balanced" ;;
  esac
}

get_override() {
  local key="$1"
  echo "${CONFIG_JSON:-{\}}" | jq -r ".overrides.${key} // empty" 2>/dev/null
}

get_action() {
  local gate="$1"
  local mode="$2"

  # Per-gate override takes precedence
  local override
  override=$(get_override "${gate}_action")
  if [ -n "$override" ]; then
    # Validate: only allow known values
    case "$override" in
      deny|ask|warn|pass) ;;
      *) override="" ;;
    esac
    # exfil must never be pass
    if [ "$gate" = "exfil" ] && [ "$override" = "pass" ]; then
      override=""
    fi
    [ -n "$override" ] && echo "$override" && return
  fi

  # Mode table
  case "${gate}:${mode}" in
    read:balanced)         echo "ask"  ;;
    read:strict)           echo "ask"  ;;
    read:paranoid)         echo "deny" ;;
    exfil:balanced)        echo "deny" ;;
    exfil:strict)          echo "deny" ;;
    exfil:paranoid)        echo "deny" ;;
    copy:balanced)         echo "ask"  ;;
    copy:strict)           echo "deny" ;;
    copy:paranoid)         echo "deny" ;;
    unknown:balanced)      echo "pass" ;;
    unknown:strict)        echo "ask"  ;;
    unknown:paranoid)      echo "deny" ;;
    content_warn:balanced) echo "warn" ;;
    content_warn:strict)   echo "warn" ;;
    content_warn:paranoid) echo "deny" ;;
    *)                     echo "ask"  ;;
  esac
}

# -- Response generation --

warn() {
  local event_name="${HOOK_EVENT:-PreToolUse}"
  jq -n --arg reason "$1" --arg event "$event_name" '{
    hookSpecificOutput: {
      hookEventName: $event,
      permissionDecision: "ask",
      permissionDecisionReason: ("⚠️ " + $reason)
    }
  }'
  exit 0
}

deny() {
  local event_name="${HOOK_EVENT:-PreToolUse}"
  jq -n --arg reason "$1" --arg event "$event_name" '{
    hookSpecificOutput: {
      hookEventName: $event,
      permissionDecision: "deny",
      permissionDecisionReason: ("🚫 " + $reason)
    }
  }'
  exit 0
}

ask() {
  local event_name="${HOOK_EVENT:-PreToolUse}"
  jq -n --arg reason "$1" --arg event "$event_name" '{
    hookSpecificOutput: {
      hookEventName: $event,
      permissionDecision: "ask",
      permissionDecisionReason: ("⚠️ " + $reason)
    }
  }'
  exit 0
}

post_warn() {
  jq -n --arg msg "$1" '{
    hookSpecificOutput: {
      hookEventName: "PostToolUse",
      additionalContext: $msg
    }
  }'
  exit 0
}

# -- Pattern building --

# Map pattern filename to custom_patterns JSON key
_pattern_key_for_file() {
  local filename
  filename=$(basename "$1" .txt)
  echo "$filename" | tr '-' '_'
}

build_regex() {
  local file="$1"
  local key file_patterns custom_deny result

  # 1) Built-in patterns from file
  file_patterns=$(grep -v '^#' "$file" 2>/dev/null | grep -v '^[[:space:]]*$' | tr '\n' '|' | sed 's/|$//')

  # 2) Custom deny patterns from config JSON
  key=$(_pattern_key_for_file "$file")
  custom_deny=$(echo "${CONFIG_JSON:-{\}}" | jq -r ".custom_patterns.${key}.deny[]? // empty" 2>/dev/null | tr '\n' '|' | sed 's/|$//')

  # 3) Merge file + deny
  if [ -n "$file_patterns" ] && [ -n "$custom_deny" ]; then
    result="${file_patterns}|${custom_deny}"
  elif [ -n "$file_patterns" ]; then
    result="$file_patterns"
  elif [ -n "$custom_deny" ]; then
    result="$custom_deny"
  else
    result=""
  fi

  # Return impossible pattern if empty to avoid matching everything
  echo "${result:-^\b\$NEVER_MATCH\$}"
}

# Check if a target string is allowed by custom_patterns allow list.
# Priority: deny > allow > default
# Returns 0 = allowed (skip block), 1 = not allowed (proceed to block)
is_custom_allowed() {
  local file="$1"
  local target="$2"
  local key
  key=$(_pattern_key_for_file "$file")

  # Build allow regex
  local allow_regex
  allow_regex=$(echo "${CONFIG_JSON:-{\}}" | jq -r ".custom_patterns.${key}.allow[]? // empty" 2>/dev/null | tr '\n' '|' | sed 's/|$//')
  [ -z "$allow_regex" ] && return 1

  # Check if target matches allow
  echo "$target" | grep -qiE "$allow_regex" || return 1

  # Matched allow — but deny overrides allow
  local deny_regex
  deny_regex=$(echo "${CONFIG_JSON:-{\}}" | jq -r ".custom_patterns.${key}.deny[]? // empty" 2>/dev/null | tr '\n' '|' | sed 's/|$//')
  if [ -n "$deny_regex" ] && echo "$target" | grep -qiE "$deny_regex"; then
    return 1
  fi

  return 0
}
