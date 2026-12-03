#!/bin/sh
# On the workstation: the reuse law on the card, in rate and in joules. N headers per nonce share one message
# schedule, N = 1..6, all at one block of 768 threads per multiprocessor; then the one-header kernel with its
# candidates in two different orders (fast/stone_fast.cu, sf_scan against sf_scan_near). Each load about 20 s,
# power samples and temperature every 5 s (fast/heat_run.sh), 20 s of rest between loads.
# usage (there): sh fast/law_set.sh HEADER160HEX
set -u
H="$1"
run() { sh fast/heat_run.sh "$@" | grep -v 't=5:\|t=25\|t=30'; sleep 20; }
run n1 20 env SF_TPB=768 ./build/stone_fast_r80 bench "$H" 1365 256 34
run n2 20 env SF_TPB=768 ./build/stone_fast_x_r80 bench 2 "$H" 1365 128 37
run n3 20 env SF_TPB=768 ./build/stone_fast_x_r80 bench 3 "$H" 1365 85 39
run n4 20 env SF_TPB=768 ./build/stone_fast_x_r80 bench 4 "$H" 1365 64 40
run n5 20 env SF_TPB=768 ./build/stone_fast_x_r80 bench 5 "$H" 1365 51 40
run n6 20 env SF_TPB=768 ./build/stone_fast_x_r80 bench 6 "$H" 1365 42 40
run far_a 20 env SF_TPB=768 ./build/stone_fast_r80 bench "$H" 1365 256 34
run near_a 20 env SF_TPB=768 SF_NEAR=1 ./build/stone_fast_r80 bench "$H" 1365 256 34
run far_b 20 env SF_TPB=768 ./build/stone_fast_r80 bench "$H" 1365 256 34
run near_b 20 env SF_TPB=768 SF_NEAR=1 ./build/stone_fast_r80 bench "$H" 1365 256 34
