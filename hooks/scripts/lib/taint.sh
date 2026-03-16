#!/bin/bash
# lib/taint.sh — Taint tracking
#
# Tracks files containing secrets and prevents their exfiltration.
# Maintains logs per session in /tmp/credential-guard-{SESSION_ID}/.

# SESSION_ID is expected to be set from stdin JSON before sourcing.
# Falls back to "default" if unset.
TAINT_DIR="/tmp/credential-guard-${SESSION_ID:-default}"

taint_init() {
  mkdir -p "$TAINT_DIR"
}

taint_record() {
  local source="$1"
  local type="$2"
  local snippet_hash="$3"
  taint_init
  printf '%s\t%s\t%s\t%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%S)" \
    "$type" \
    "$source" \
    "$snippet_hash" \
    >> "$TAINT_DIR/taint.log"
}

taint_check() {
  local target="$1"
  [ ! -f "$TAINT_DIR/taint.log" ] && return 1
  grep -qF "$target" "$TAINT_DIR/taint.log" 2>/dev/null
}

taint_list_sources() {
  [ ! -f "$TAINT_DIR/taint.log" ] && return
  awk -F'\t' '{print $3}' "$TAINT_DIR/taint.log" | sort -u
}

taint_cleanup() {
  if [ -d "$TAINT_DIR" ]; then
    rm -rf "$TAINT_DIR"
  fi
  # Clean up old sessions (older than 24 hours)
  find /tmp -maxdepth 1 -name 'credential-guard-*' -type d -mmin +1440 -exec rm -rf {} + 2>/dev/null || true
}
