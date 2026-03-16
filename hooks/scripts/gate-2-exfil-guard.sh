#!/bin/bash
# gate-2-exfil-guard.sh — Block exfiltration of secrets via Bash commands
#
# PreToolUse: Bash
# Pattern files:
#   patterns/network-commands.txt  — Network commands
#   patterns/secret-patterns.txt   — Secret file patterns
#   patterns/blocked-domains.txt   — Destination blocklist
# Actions:
#   deny — network send + secret reference
#   ask  — copy/move of secret files (pre-exfiltration stage)
set -euo pipefail

HOOK_EVENT="PreToolUse"
source "$(dirname "$0")/lib/common.sh"
source "$(dirname "$0")/lib/taint.sh"

INPUT=$(cat)
load_config
is_gate_disabled "gate2" && exit 0

COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // empty' 2>/dev/null)
SESSION_ID=$(echo "$INPUT" | jq -r '.session_id // empty' 2>/dev/null)
[ -z "$COMMAND" ] && exit 0

# Normalize command: strip quotes, backslashes, unwrap ${} to improve pattern matching
NORMALIZED=$(echo "$COMMAND" | sed "s/[\"'\\\\]//g" | sed 's/\${\([^}]*\)}/\1/g')

# Build regex from pattern files
NET_CMD="\\b($(build_regex "$PATTERNS_DIR/network-commands.txt"))\\b"
SECRET_REF="($(build_regex "$PATTERNS_DIR/secret-patterns.txt"))"

# -- Get actions --
EXFIL_ACTION=$(get_action "exfil" "$MODE")
COPY_ACTION=$(get_action "copy" "$MODE")
UNKNOWN_ACTION=$(get_action "unknown" "$MODE")

respond_exfil() {
  local reason="$1"
  case "$EXFIL_ACTION" in
    pass) exit 0 ;;
    ask)  ask "$reason" ;;
    *)    deny "$reason" ;;
  esac
}

respond_copy() {
  local reason="$1"
  case "$COPY_ACTION" in
    pass) exit 0 ;;
    deny) deny "$reason" ;;
    *)    ask "$reason" ;;
  esac
}

respond_unknown() {
  local reason="$1"
  case "$UNKNOWN_ACTION" in
    pass) exit 0 ;;
    deny) deny "$reason" ;;
    *)    ask "$reason" ;;
  esac
}

# Check for secret references (both original and normalized strings)
# Respects custom allow patterns (but deny overrides allow)
has_secret_ref() {
  if echo "$COMMAND" | grep -qiE "$SECRET_REF" || echo "$NORMALIZED" | grep -qiE "$SECRET_REF"; then
    # Check if the command references something explicitly allowed
    is_custom_allowed "$PATTERNS_DIR/secret-patterns.txt" "$COMMAND" && return 1
    return 0
  fi
  return 1
}

# Check for network commands (both original and normalized)
has_net_cmd() {
  echo "$COMMAND" | grep -qiE "$NET_CMD" && return 0
  echo "$NORMALIZED" | grep -qiE "$NET_CMD" && return 0
  return 1
}

# ──────────────────────────────────────────────
# 0) Command obfuscation detection
# ──────────────────────────────────────────────

# Variable concatenation to obfuscate command names (X=cu Y=rl; "${X}${Y}" ...)
if echo "$COMMAND" | grep -qiE '\$\{?[A-Z_]+\}?\$\{?[A-Z_]+\}?' && has_secret_ref; then
  respond_exfil "Variable concatenation obfuscation + secret reference detected"
fi

# Single variable indirection (CMD=curl; "$CMD" ... or ${CMD} ...)
if echo "$COMMAND" | grep -qiE '\$\{?[A-Z_]+\}?' && has_secret_ref; then
  respond_exfil "Variable indirection + secret reference detected"
fi

# Base64-encoded command piped to bash
if echo "$COMMAND" | grep -qiE 'base64.*\|\s*(ba)?sh' || echo "$COMMAND" | grep -qiE '\|\s*(ba)?sh' && echo "$COMMAND" | grep -qiE 'base64'; then
  respond_exfil "Base64-encoded command piped to shell"
fi

# External script execution (bash /tmp/xxx.sh, sh ./helper.sh)
# Always ask regardless of mode — script content is opaque
if echo "$COMMAND" | grep -qiE '\b(ba)?sh\s+[/.]' && ! echo "$COMMAND" | grep -qiE '\b(ba)?sh\s+-c\b'; then
  ask "External script execution detected"
fi

# /dev/tcp direct socket (sending without network commands)
if echo "$COMMAND" | grep -qiE '/dev/(tcp|udp)/'; then
  if has_secret_ref; then
    respond_exfil "/dev/tcp direct socket + secret reference detected"
  fi
  respond_unknown "/dev/tcp direct socket communication detected"
fi

# ──────────────────────────────────────────────
# 1) Copy / move / link / archive / redirect of secret files
# ──────────────────────────────────────────────

# 1a) Shell redirect with secret reference (cat .env > /tmp/x)
#     Require > not preceded by = (to avoid matching => arrow functions)
if echo "$COMMAND" | grep -qE '(^|[^=])>{1,2}[[:space:]]*\S' && has_secret_ref; then
  # Record redirect destination as tainted
  if [ -n "$SESSION_ID" ]; then
    TAINT_DIR="/tmp/credential-guard-${SESSION_ID}"
    redirect_dest=$(echo "$COMMAND" | grep -oE '>{1,2}[[:space:]]*\S+' | tail -1 | sed 's/^>*[[:space:]]*//')
    [ -n "$redirect_dest" ] && taint_record "$redirect_dest" "REDIRECT" "from-secret-ref"
  fi
  # If also has network command, treat as exfil
  if has_net_cmd; then
    respond_exfil "Redirect + network send of secret files detected"
  fi
  respond_copy "Shell redirect of secret files detected"
fi

# 1b) cp/mv/ln/tar/zip/gzip with secret reference
if echo "$COMMAND" | grep -qiE '\b(cp|mv|ln|tar|zip|gzip)\b' && has_secret_ref; then
  # Record copy destination as tainted
  if [ -n "$SESSION_ID" ]; then
    TAINT_DIR="/tmp/credential-guard-${SESSION_ID}"
    local_dest=""
    # tar: archive path follows -f or is first arg after flags (czf <archive>)
    if echo "$COMMAND" | grep -qiE '\btar\b'; then
      local_dest=$(echo "$COMMAND" | grep -oiE '\btar\s+[a-z]*f\s+\S+' | awk '{print $NF}')
    # zip: first non-flag arg is the archive
    elif echo "$COMMAND" | grep -qiE '\bzip\b'; then
      local_dest=$(echo "$COMMAND" | grep -oiE '\bzip\s+\S+' | awk '{print $2}')
    # cp/mv/ln: last arg is destination
    else
      local_dest=$(echo "$COMMAND" | awk '{print $NF}')
    fi
    [ -n "$local_dest" ] && taint_record "$local_dest" "COPY" "from-secret-ref"
  fi
  # If also has network command, treat as exfil (deny), not just copy (ask)
  if has_net_cmd; then
    respond_exfil "Copy/archive + network send of secret files detected"
  fi
  respond_copy "Copy/move/archive of secret files detected"
fi

# ──────────────────────────────────────────────
# 2) Legitimate tool abuse detection
#    (tools that can send data externally without being network commands)
# ──────────────────────────────────────────────
if echo "$COMMAND" | grep -qiE '\bgh\s+(gist\s+create|issue\s+create|pr\s+create|api)\b' && has_secret_ref; then
  respond_exfil "Possible secret exfiltration via GitHub CLI"
fi

if echo "$COMMAND" | grep -qiE '\bgit\s+(push|remote\s+add)\b' && has_secret_ref; then
  respond_exfil "Possible secret exfiltration via git push"
fi

if echo "$COMMAND" | grep -qiE '\bdocker\s+(build|push)\b' && has_secret_ref; then
  respond_exfil "Possible secret leakage via Docker build/push"
fi

if echo "$COMMAND" | grep -qiE '\b(npm\s+publish|pip\s+upload|gem\s+push)\b' && has_secret_ref; then
  respond_exfil "Possible secret leakage via package publish"
fi

# ──────────────────────────────────────────────
# 3) Language runtime exfiltration
#    (python -c, node -e, ruby -e, perl -e, php -r)
# ──────────────────────────────────────────────
if echo "$COMMAND" | grep -qiE '\b(python3?|node|ruby|perl|php)\s+(-[ce]|-r)\b' && has_secret_ref; then
  respond_exfil "Possible secret exfiltration via language runtime"
fi

# ──────────────────────────────────────────────
# 4) Taint check + Network send inspection
# ──────────────────────────────────────────────

# 4-pre) Tainted data reference check
if [ -n "$SESSION_ID" ]; then
  TAINT_DIR="/tmp/credential-guard-${SESSION_ID}"
  tainted_sources=$(taint_list_sources 2>/dev/null || true)
  if [ -n "$tainted_sources" ]; then
    while IFS= read -r src; do
      if echo "$COMMAND" | grep -qF "$src"; then
        if has_net_cmd; then
          # Network send of tainted data → deny
          respond_exfil "Network send of tainted data detected (source: $src)"
        else
          # Local reference to tainted data → ask (not deny)
          respond_copy "Tainted data reference detected (source: $src)"
        fi
      fi
    done <<< "$tainted_sources"
  fi
fi

# Skip if no network command is present
if ! has_net_cmd; then
  exit 0
fi

# 4a) Destination blocklist
BLOCKED_DOMAINS_FILE="$PATTERNS_DIR/blocked-domains.txt"
if [ -f "$BLOCKED_DOMAINS_FILE" ]; then
  BLOCKED_REGEX=$(build_regex "$BLOCKED_DOMAINS_FILE")
  if [ -n "$BLOCKED_REGEX" ] && echo "$COMMAND" | grep -qiE "$BLOCKED_REGEX"; then
    respond_exfil "Blocklisted destination detected"
  fi
fi

# 4a2) Network + secret value in command string (check both raw and normalized)
CONTENT_REGEX=$(build_regex "$PATTERNS_DIR/secret-content-patterns.txt")
if [ -n "$CONTENT_REGEX" ]; then
  if echo "$COMMAND" | grep -qE -- "$CONTENT_REGEX" 2>/dev/null || \
     echo "$NORMALIZED" | grep -qE -- "$CONTENT_REGEX" 2>/dev/null; then
    respond_exfil "Network send with embedded secret value detected"
  fi
fi

# 4b) Network + secret file reference → deny
if has_secret_ref; then
  respond_exfil "Network send + secret file reference detected"
fi

# 4c) Network + base64 (data obfuscation indicator) → deny
if echo "$COMMAND" | grep -qiE '\bbase64\b'; then
  respond_exfil "Network send + base64 encoding detected"
fi

exit 0
