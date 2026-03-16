#!/bin/bash
# lib/entropy.sh — Shannon entropy calculation
#
# Detects high-entropy strings (random API keys, etc.).

calc_entropy() {
  local str="$1"
  [ -z "$str" ] && echo "0" && return

  echo "$str" | awk '
  BEGIN { FS="" }
  {
    for (i=1; i<=NF; i++) {
      freq[$i]++
      total++
    }
  }
  END {
    if (total == 0) { print 0; exit }
    entropy = 0
    for (c in freq) {
      p = freq[c] / total
      if (p > 0) {
        entropy -= p * (log(p) / log(2))
      }
    }
    printf "%.2f\n", entropy
  }'
}

is_high_entropy() {
  local str="$1"
  local threshold="${2:-4.5}"

  # Skip strings shorter than 8 characters
  [ "${#str}" -lt 8 ] && return 1

  # Skip overly long strings (not API keys)
  [ "${#str}" -gt 500 ] && return 1

  local entropy
  entropy=$(calc_entropy "$str")

  awk -v e="$entropy" -v t="$threshold" 'BEGIN { exit (e+0 >= t+0) ? 0 : 1 }'
}
