#!/bin/sh
# Rate for a list of (register cap, headers per nonce, threads per block). M = 1 means the one-header kernel.
# usage, on the workstation: sh fast/sweep3.sh HEADER160HEX "CAP:M:TPB CAP:M:TPB ..."
# Binaries come from fast/reg_one.sh. A launch that does not fit on a multiprocessor prints no rate.
set -eu
H="$1"
for P in $2; do
  R=${P%%:*}
  X=${P#*:}
  M=${X%%:*}
  T=${X##*:}
  B=$((1048576 / T))
  if [ "$M" = 1 ]; then
    O=$(SF_TPB=$T timeout 30 ./build/stone_fast_r$R bench "$H" $B 256 3 2>&1 | tail -1)
  else
    O=$(SF_TPB=$T timeout 30 ./build/stone_fast_x_r$R bench "$M" "$H" $B $((256 / M)) 3 2>&1 | tail -1)
  fi
  echo "cap $R, $M per nonce, $T per block ($((65536 / R / T)) block(s), $((65536 / R / T * T / 32)) warps): $(echo "$O" | grep -o '= [0-9.]* MH/s' | head -1)"
done
