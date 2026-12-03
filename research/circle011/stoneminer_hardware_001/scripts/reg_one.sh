#!/bin/sh
# Build one benchmark binary at one register cap. usage: sh fast/reg_one.sh s|x CAP
set -eu
K="$1"
R="$2"
if [ "$K" = s ]; then SRC=fast/stone_fast.cu; OUT=build/stone_fast_r$R; else SRC=fast/stone_fast_x.cu; OUT=build/stone_fast_x_r$R; fi
nvcc -arch=sm_61 -O3 -std=c++17 -I fast -maxrregcount="$R" -Xptxas -v "$SRC" -o "$OUT" 2> "build/reg_${K}_$R.log"
echo "built $K $R"
