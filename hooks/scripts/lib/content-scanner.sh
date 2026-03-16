#!/bin/bash
# lib/content-scanner.sh — Mechanical secret detection
#
# Detects secrets in text using pattern matching + entropy.
# The LLM never sees the content — shell scripts process it mechanically.

# Dependencies: common.sh, entropy.sh must be sourced first

scan_content() {
  local text="$1"
  [ -z "$text" ] && return 1

  local content_patterns_file="$PATTERNS_DIR/secret-content-patterns.txt"
  local detected=""

  # 1) Known pattern matching (line-by-line to handle complex patterns)
  if [ -f "$content_patterns_file" ]; then
    while IFS= read -r pattern; do
      [ -z "$pattern" ] && continue
      if echo "$text" | grep -qE -- "$pattern" 2>/dev/null; then
        local match
        match=$(echo "$text" | grep -oE -- "$pattern" 2>/dev/null | head -1)
        detected="pattern:${match:0:40}"
        break
      fi
    done < <(grep -v '^#' "$content_patterns_file" | grep -v '^[[:space:]]*$')
  fi

  # 2) Entropy check on KEY=VALUE lines (multiple formats)
  if [ -z "$detected" ]; then
    local high_entropy_line
    high_entropy_line=$(echo "$text" | grep -E \
      -e '^[A-Z_]{2,}=' \
      -e '^export\s+[A-Z_]{2,}=' \
      -e '^\s+[A-Z_]{2,}=' \
      -e '^\s*"[^"]+"\s*:\s*"[^"]{20,}"' \
      -e '^\s*[a-zA-Z_-]+\s*:\s*[^\s]{20,}' \
      | while IFS= read -r line; do
        # Extract value part
        value=$(echo "$line" | sed -E 's/^[^=:]*[=:]\s*//;s/^["'"'"']//;s/["'"'"'].*$//' | tr -d '[:space:]')
        if [ -n "$value" ] && [ "${#value}" -ge 8 ] && is_high_entropy "$value"; then
          echo "${line%%[=:]*}"
          break
        fi
      done)
    if [ -n "$high_entropy_line" ]; then
      detected="entropy:${high_entropy_line}"
    fi
  fi

  if [ -n "$detected" ]; then
    echo "$detected"
    return 0
  fi
  return 1
}

# Convert detection result to human-readable description
describe_detection() {
  local detection="$1"
  local type="${detection%%:*}"
  local detail="${detection#*:}"

  case "$type" in
    pattern)  echo "known secret pattern ($detail)" ;;
    entropy)  echo "high-entropy value ($detail)" ;;
    *)        echo "suspected secret ($detection)" ;;
  esac
}

# Hash detection result for taint recording
hash_detection() {
  local text="$1"
  echo "$text" | shasum -a 256 | cut -c1-16
}
