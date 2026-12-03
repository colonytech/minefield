#!/bin/sh
# On the workstation: instruction counts inside the scan loop only (from the target of the longest backward branch to
# that branch), by kind. usage (there): sh fast/sass_loop.sh BINARY FUNCTION_SUBSTRING
BIN=${1:-build/stone_fast}
FN=${2:-sf_scan}
cuobjdump -sass "$BIN" > build/sass_loop.txt 2>/dev/null
awk -v fn="$FN" '
  /Function : / { on = index($0, fn) > 0 }
  on && /\/\*[0-9a-f]+\*\// {
    line = $0
    match(line, /\/\*[0-9a-f]+\*\//)
    addr = substr(line, RSTART + 2, RLENGTH - 4)
    sub(/^[ \t]*\/\*[0-9a-f]+\*\/[ \t]*/, "", line)
    split(line, p, /[ \t(;]/)
    op = p[1]
    if (op ~ /^@/) op = p[2]
    sub(/\..*/, "", op)
    if (op == "") next
    n++
    A[n] = addr; O[n] = op; idx[addr] = n
    if (op == "BRA" && match(line, /0x[0-9a-f]+/)) {
      t = substr(line, RSTART + 2, RLENGTH - 2)
      while (length(t) < length(addr)) t = "0" t
      if ((t in idx) && n - idx[t] > hi - lo) { lo = idx[t]; hi = n }      # the longest backward branch
    }
  }
  END {
    if (!hi) { print "no backward branch found"; exit 1 }
    for (i = lo; i <= hi; i++) c[O[i]]++
    printf "loop of %d instructions (of %d in the function):", hi - lo + 1, n
    for (k in c) printf " %s %d", k, c[k]
    printf "\n"
  }' build/sass_loop.txt
