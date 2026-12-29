#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
# =============================================================================
# scripts/autosar_scan.sh: scan for forbidden language constructs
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
#   4. std::mutex / lock_guard / unique_lock    (no dependency on the OS)
#   5. while / do / goto / for (;;)             (every loop has a limit)
#
# Comments are removed first, so that English words in them ("free slot", "new
# handshake") are not counted.
# =============================================================================

# set -e is not used: `grep` exits 1 when it finds nothing, which is the passing case.
set -u
cd "$(dirname "$0")/.." || exit 2

echo "=== Scan for forbidden constructs ==="
FAIL=0
if ! CODE=$(set -o pipefail
            cat src/*.cpp include/zzta/*.hpp \
              | perl -0777 -pe 's{/\*.*?\*/}{}gs' \
              | sed -e 's://.*$::'); then
  echo "The source files could not be read." >&2
  exit 2
fi

scan() {  # $1 = regex, $2 = human label
  local count
  count=$(printf '%s\n' "$CODE" | grep -cE "$1")
  echo "  $2: $count"
  if [ "$count" -gt 0 ]; then FAIL=1; fi
}

scan '\b(try|catch|throw)\b' \
     "try / catch / throw"
scan '(\bnew\b[[:space:]]+[A-Za-z_]|\bdelete\b[[:space:]]|\b(malloc|free|calloc|realloc)[[:space:]]*\()' \
     "new / delete / malloc / free"
scan 'std::(vector|map|list|string|shared_ptr|unique_ptr|deque|forward_list)' \
     "std::vector / map / string / smart pointers"
scan 'std::(mutex|lock_guard|unique_lock|recursive_mutex)' \
     "std::mutex / lock_guard"
scan '(\bwhile[[:space:]]*\(|\bdo[[:space:]]*(\{|$)|\bgoto\b|\bfor[[:space:]]*\([^;]*;[[:space:]]*;)' \
     "while / do / goto / for (;;)"

if [ "$FAIL" -ne 0 ]; then
  echo ""
  echo "Forbidden constructs found."
  exit 1
fi

echo ""
echo "No forbidden construct found."
