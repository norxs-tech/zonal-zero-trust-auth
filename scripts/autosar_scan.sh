#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
# =============================================================================
# scripts/autosar_scan.sh — scan for forbidden language constructs
#
# norxs Technology LLC | (c) 2026 | https://norxs.com
#
# Scans src/ and include/zzta/ and exits non-zero on any hit. CI runs the same script.
#
#   ./scripts/autosar_scan.sh
#
# Forbidden:
#   1. try / catch / throw
#   2. new / delete / malloc / calloc / realloc / free
#   3. std::vector / map / list / string / smart pointers (dynamic containers)
#   4. std::mutex / lock_guard / unique_lock    (no OS synchronisation deps)
#
# Comments are stripped BEFORE scanning so English words inside Doxygen
# comments ("free slot", "new handshake", "lock-free") are not miscounted.
# =============================================================================

# set -e is intentionally NOT used: `grep` exits 1 on zero matches, which is
# the PASSING case here and must not abort the script.
set -u
cd "$(dirname "$0")/.."

echo "=== Scan for forbidden constructs ==="
FAIL=0

strip_comments() {
  cat src/*.cpp include/zzta/*.hpp 2>/dev/null \
    | perl -0777 -pe 's{/\*.*?\*/}{}gs' \
    | sed -e 's://.*$::'
}

scan() {  # $1 = regex, $2 = human label
  local count
  count=$(strip_comments | grep -E "$1" | wc -l)
  echo "  $2: $count"
  [ "$count" -gt 0 ] && FAIL=1 || true
}

scan '\b(try|catch|throw)\b' \
     "try / catch / throw"
scan '(\bnew\b[[:space:]]+[A-Za-z_]|\bdelete\b[[:space:]]|\b(malloc|free|calloc|realloc)[[:space:]]*\()' \
     "new / delete / malloc / free"
scan 'std::(vector|map|list|string|shared_ptr|unique_ptr|deque|forward_list)' \
     "std::vector / map / string / smart pointers"
scan 'std::(mutex|lock_guard|unique_lock|recursive_mutex)' \
     "std::mutex / lock_guard"

if [ "$FAIL" -ne 0 ]; then
  echo ""
  echo "Forbidden constructs found."
  exit 1
fi

echo ""
echo "No forbidden construct found."
