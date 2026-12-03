#!/bin/sh
# One binary, one kernel: rate against how many blocks of what size sit on a multiprocessor at once.
# An unused shared-memory request per block caps the resident blocks (SHARED bytes per multiprocessor / request).
# usage, on the workstation: sh fast/occ2.sh BINARY M HEADER160HEX SHARED "TPB:BLOCKS TPB:BLOCKS ..."
set -eu
BIN="$1"
M="$2"
H="$3"
SH="$4"
for P in $5; do
  T=${P%%:*}
  B=${P##*:}
  S=$((SH / B))
  if [ "$S" -gt 49152 ]; then S=49152; fi
  R=$(SF_TPB=$T SF_SHM=$S timeout 30 "$BIN" bench "$M" "$H" $((1048576 / T)) $((256 / M)) 3 | tail -1 | grep -o '= [0-9.]* MH/s' | head -1)
  echo "$T threads per block, at most $B blocks ($((T * B / 32)) warps asked): $R"
done
