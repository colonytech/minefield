#!/bin/sh
# On the workstation: joules per hash for the same five-header kernel in different thread groupings, for the
# one-header kernel, and for the first kernel. Each load runs about 20 s; the card's own power samples and its
# temperature are read every 5 s (fast/heat_run.sh); 25 s of rest between loads. Clock offset untouched.
# usage (there): sh fast/heat_set.sh HEADER160HEX
set -u
H="$1"
run() { sh fast/heat_run.sh "$@" | grep -v 't=5:\|t=25\|t=30'; sleep 25; }
run five_1x768 20 env SF_TPB=768 ./build/stone_fast_x_r80 bench 5 "$H" 1365 51 40
run five_3x256 20 env SF_TPB=256 ./build/stone_fast_x_r80 bench 5 "$H" 4096 51 36
run five_6x128 20 env SF_TPB=128 ./build/stone_fast_x_r80 bench 5 "$H" 8192 51 32
run five_12x64 20 env SF_TPB=64 ./build/stone_fast_x_r80 bench 5 "$H" 16384 51 32
run one_1x768 20 env SF_TPB=768 ./build/stone_fast_r80 bench "$H" 1365 256 34
run first_ring 20 sh fast/ring_load.sh "$H" 860
run five_1x768_again 20 env SF_TPB=768 ./build/stone_fast_x_r80 bench 5 "$H" 1365 51 40
