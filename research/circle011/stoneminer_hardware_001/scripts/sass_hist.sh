#!/bin/sh
# On the workstation: instruction histogram of the scan kernel in build/stone_fast (cuobjdump -sass).
# usage (there): sh fast/sass_hist.sh [BINARY] [FUNCTION_SUBSTRING]
BIN=${1:-build/stone_fast}
FN=${2:-sf_scan}
cuobjdump -sass "$BIN" > build/sass.txt 2>/dev/null
awk -v fn="$FN" '
  /Function : / { on = index($0, fn) > 0 }
  on && /\/\*[0-9a-f]+\*\// {
    line = $0
    sub(/^[ \t]*\/\*[0-9a-f]+\*\/[ \t]*/, "", line)
    split(line, p, /[ \t(;]/)
    op = p[1]
    if (op ~ /^@/) op = p[2]
    sub(/\..*/, "", op)
    if (op != "") n[op]++
    total++
  }
  END { for (k in n) printf "%7d %s\n", n[k], k; printf "%7d TOTAL\n", total }' build/sass.txt | sort -rn | head -30
