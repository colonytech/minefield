#!/bin/sh
# On the workstation: one load of fixed length, with the card's own readings sampled every 5 s.
# The fans run at a fixed speed (wired to 12 V), so temperature at equal time under load is a reading of power.
# Prints: start temperature; one line per sample (seconds, temperature, clock, power figures if the card gives any);
# the rate; and the temperature 10 s after the load ends.
# usage (there): sh fast/heat_run.sh LABEL SECONDS COMMAND...     e.g. sh fast/heat_run.sh one768 60 env SF_TPB=768 ./build/stone_fast_x_r80 bench 5 HEADER 1365 51 LAUNCHES
set -u
LABEL=$1
SECS=$2
shift 2
T0=$(nvidia-smi --query-gpu=temperature.gpu --format=csv,noheader)
echo "$LABEL start: $T0 C"
OUT=build/heat_$LABEL.txt
timeout $((SECS + 40)) "$@" > "$OUT" 2>&1 &
PID=$!
t=0
while kill -0 "$PID" 2>/dev/null && [ "$t" -lt $((SECS + 40)) ]; do
  sleep 5
  t=$((t + 5))
  S=$(nvidia-smi --query-gpu=temperature.gpu,clocks.gr,utilization.gpu --format=csv,noheader)
  P=$(nvidia-smi -q -d POWER | grep -i -A8 'power samples' | grep -i 'avg\|max\|min' | tr -s ' ' | tr '\n' ';')
  echo "$LABEL t=$t: $S ${P:+| $P}"
done
wait "$PID" 2>/dev/null
tail -1 "$OUT" | cut -c1-110
sleep 10
echo "$LABEL 10 s after: $(nvidia-smi --query-gpu=temperature.gpu --format=csv,noheader) C"
