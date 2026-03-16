#!/bin/bash
# gate-0-prompt-scan.sh — Detect secrets in user input
#
# UserPromptSubmit: When a user accidentally pastes API keys, etc.,
# exit 2 excludes the prompt from context.
set -euo pipefail

HOOK_EVENT="UserPromptSubmit"
source "$(dirname "$0")/lib/common.sh"
source "$(dirname "$0")/lib/entropy.sh"
source "$(dirname "$0")/lib/content-scanner.sh"

INPUT=$(cat)
load_config
is_gate_disabled "gate0" && exit 0

PROMPT=$(echo "$INPUT" | jq -r '.prompt // empty' 2>/dev/null)
[ -z "$PROMPT" ] && exit 0

# Scan prompt for secrets
detection=$(scan_content "$PROMPT" 2>/dev/null || true)

if [ -n "$detection" ]; then
  desc=$(describe_detection "$detection")
  # exit 2: exclude prompt from context
  echo "⚠️ Detected secret ($desc) in input. Please use a redacted version." >&2
  exit 2
fi

exit 0
