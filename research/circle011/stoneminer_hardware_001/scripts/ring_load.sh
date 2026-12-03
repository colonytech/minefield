#!/bin/sh
# On the workstation: about 20 s of the first kernel (cuda/live_scan.cu, kernel "ring") as a steady load:
# N batches of 4,194,304 nonces of one header, difficulty-1 target. Prints the candidates scanned and the rate.
# usage (there): sh fast/ring_load.sh HEADER160HEX [N]
set -eu
H="$1"
N="${2:-860}"
T=00000000ffff0000000000000000000000000000000000000000000000000000
awk -v h="$H" -v t="$T" -v n="$N" 'BEGIN { for (i = 0; i < n; i++) print "SCAN", h, t, i * 4194304, 4194304, "ring"; print "EXIT" }' > build/ring_load.txt
./build/stoneminer_live < build/ring_load.txt | awk '/^RESULT/ { c += $2; ms += $3 } END { printf "total: %.0f candidates, gpu %.3f s = %.2f MH/s (first kernel, ring)\n", c, ms / 1e3, c / ms / 1e3 }'
