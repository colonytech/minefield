#!/bin/sh
# Does the live scanner (cuda/live_scan.cu, kernel "ring") report every hit? Compare it with the CPU reference on a
# relaxed target (18 leading zero bits, about 16 hits in 2^22 nonces) over several nonce ranges of one real header.
# usage, on the workstation, from the folder holding cuda/, fast/ and build/:  sh fast/ring_check.sh HEADER160HEX [KERNEL]
set -eu
H="$1"
K="${2:-ring}"
T=00003fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
N=4194304
: > build/ring_in.txt
for S in 0 4194304 1073741824 2147483648 3221225472 4290772992; do
  echo "SCAN $H $T $S $N $K" >> build/ring_in.txt
done
echo EXIT >> build/ring_in.txt
timeout 60 ./build/stoneminer_live < build/ring_in.txt > build/ring_out.txt
grep -c '^RESULT' build/ring_out.txt
i=0
for S in 0 4194304 1073741824 2147483648 3221225472 4290772992; do
  i=$((i + 1))
  sed -n "$((i + 1))p" build/ring_out.txt | tr ' ' '\n' | grep ':' | sort > build/ring_gpu_$i.txt
  timeout 120 ./build/ref_scan "$H" 18 "$S" "$N" | sort > build/ring_cpu_$i.txt
  g=$(wc -l < build/ring_gpu_$i.txt)
  c=$(wc -l < build/ring_cpu_$i.txt)
  if cmp -s build/ring_gpu_$i.txt build/ring_cpu_$i.txt; then r=identical; else r=DIFFERENT; fi
  echo "start $S: scanner $g hits, CPU $c hits, lists $r"
done
