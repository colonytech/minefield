#!/bin/sh
# On the workstation: joules per distinct verified candidate on identical candidate sets.
# Candidate set: the 80-byte header HEADER with five versions (its own and four rolled ones), every nonce of each:
# 5 x 2^32 = 21,474,836,480 distinct headers. Every path must report the same difficulty-1 hits, each with its
# full hash checked on the CPU by the scanner.
#   path ring : the first kernel (cuda/live_scan.cu, "ring"), one header at a time
#   path fast : the fast path, one header at a time (SCAN)
#   path five : the fast path, five versions per nonce sharing one schedule (SCAN5)
# While a path runs, the card's own readings are taken every 5 s: temperature, clock, power samples.
# usage (there): sh fast/equal_work.sh HEADER160HEX PATH [LOG2_NONCES_PER_HEADER]     (default 32)
set -eu
H="$1"
P="$2"
LG="${3:-32}"
T=00000000ffff0000000000000000000000000000000000000000000000000000
V0=$(printf '%s' "$H" | cut -c1-8)
# the version is stored little-endian in the first four bytes; roll bits 13.. of the number as the pool lets a miner do
vhex() { b=$1; m=$2; n=$(( (0x$(printf '%s' "$b" | cut -c7-8)$(printf '%s' "$b" | cut -c5-6)$(printf '%s' "$b" | cut -c3-4)$(printf '%s' "$b" | cut -c1-2)) ^ (m << 13) )); printf '%08x' "$n"; }
hdr() { v=$(vhex "$V0" "$1"); printf '%s%s%s%s%s' "$(printf '%s' "$v" | cut -c7-8)" "$(printf '%s' "$v" | cut -c5-6)" "$(printf '%s' "$v" | cut -c3-4)" "$(printf '%s' "$v" | cut -c1-2)" "$(printf '%s' "$H" | cut -c9-160)"; }
IN=build/equal_$P.in
OUT=build/equal_$P.out
: > "$IN"
TOTAL=$((1 << LG))
case "$P" in
  ring) B=$((1 << 23)); for m in 0 1 2 3 4; do HM=$(hdr $m); s=0; while [ "$s" -lt "$TOTAL" ]; do echo "SCAN $HM $T $s $B ring" >> "$IN"; s=$((s + B)); done; done; BIN=./build/stoneminer_live ;;
  fast) B=$((1 << 28)); if [ "$B" -gt "$TOTAL" ]; then B=$TOTAL; fi; for m in 0 1 2 3 4; do HM=$(hdr $m); s=0; while [ "$s" -lt "$TOTAL" ]; do echo "SCAN $HM $T $s $B fast" >> "$IN"; s=$((s + B)); done; done; BIN=./build/stoneminer_live_fast ;;
  five) B=$((1 << 28)); if [ "$B" -gt "$TOTAL" ]; then B=$TOTAL; fi; s=0; while [ "$s" -lt "$TOTAL" ]; do echo "SCAN5 $H $T $s $B $(vhex "$V0" 0) $(vhex "$V0" 1) $(vhex "$V0" 2) $(vhex "$V0" 3) $(vhex "$V0" 4)" >> "$IN"; s=$((s + B)); done; BIN=./build/stoneminer_live_fast ;;
  *) echo "PATH is ring, fast or five"; exit 64 ;;
esac
echo EXIT >> "$IN"
echo "$P: $(($(wc -l < "$IN") - 1)) scan commands; start $(nvidia-smi --query-gpu=temperature.gpu --format=csv,noheader) C"
W0=$(date +%s.%N)
timeout 400 "$BIN" < "$IN" > "$OUT" 2>&1 &
PID=$!
: > build/equal_$P.power
while kill -0 "$PID" 2>/dev/null; do
  sleep 5
  kill -0 "$PID" 2>/dev/null || break
  nvidia-smi -q -d POWER | grep -i -A8 'power samples' | grep -i 'avg' | grep -o '[0-9.]* W' | tr -d ' W' >> build/equal_$P.power
  echo "$P: $(nvidia-smi --query-gpu=temperature.gpu,clocks.gr --format=csv,noheader), $(tail -1 build/equal_$P.power) W"
done
wait "$PID" 2>/dev/null || true
W1=$(date +%s.%N)
# hits as "version-index nonce hash", sorted; for ring and fast the version index is the header's position
: > build/equal_$P.hits
awk -v p="$P" -v hf="build/equal_$P.hits" -v per=$(( $(grep -c '^SCAN' "$IN") / 5 )) '
  /^RESULT/ { n++; c += $2; ms += $3
    for (i = 5; i <= NF; i++) { k = split($i, f, ":"); m = (p == "five") ? f[3] : int((n - 1) / per); print m, f[1], f[2] > hf } }
  END { printf "%s: %.0f nonces scanned in %d commands, gpu %.3f s\n", p, c, n, ms / 1e3 }' "$OUT"
: >> build/equal_$P.hits
sort -o build/equal_$P.hits build/equal_$P.hits
awk -v p="$P" -v w0="$W0" -v w1="$W1" -v lg="$LG" '{ s += $1; n++ } END { cand = 5 * 2 ^ lg; wall = w1 - w0; pw = n ? s / n : 0;
  printf "%s: %.0f candidates, wall %.1f s, %.1f MH/s wall, mean power %.2f W over %d samples, %.1f J, %.4f J per million candidates\n", p, cand, wall, cand / wall / 1e6, pw, n, pw * wall, pw * wall / (cand / 1e6) }' build/equal_$P.power
echo "$P: $(wc -l < build/equal_$P.hits) hits, sha256 of the list $(sha256sum build/equal_$P.hits | cut -c1-16)"
