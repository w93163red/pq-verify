#!/usr/bin/env bash
# usage: proofs/template/run.sh
# Builds reduce.c to LLVM bitcode, proves it with template.saw, then runs one
# mutant that must fail at the step it targets. Copy this directory to start
# a proof of your own code. Needs saw and clang (SAW_BIN as in proofs/README.md).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SAW_BIN="${SAW_BIN:-$(dirname "$(command -v cryptol || echo /cryptol-not-found/x)")}"
[ -x "$SAW_BIN/cryptol" ] || { echo "cryptol not found: put the SAW bin directory (saw, cryptol, solvers) on PATH or set SAW_BIN"; exit 1; }
export PATH="$SAW_BIN:$PATH"
cd "$HERE"
rm -rf build; mkdir -p build/mut
echo "$(saw --version 2>&1 | head -1)  $(clang --version | head -1)"
clang -O1 -fno-inline -g -emit-llvm -c reduce.c -o build/reduce.bc
saw template.saw 2>&1 | tee build/proof.log | grep -E '^step:|Proof succeeded|Q\.E\.D|error|failed' || true
grep -q '^step: done' build/proof.log || { echo "RESULT: proof FAILED (see build/proof.log)"; exit 1; }

# Mutant: the rounding constant 1<<25 becomes 1<<24. The proof must now fail
# at step barrett_reduce with a counterexample, not with a load or type error.
sed 's/(1 << 25)/(1 << 24)/' reduce.c > build/mut/reduce.c
[ "$(diff reduce.c build/mut/reduce.c | grep -c '^>')" = 1 ] || { echo "mutation did not apply"; exit 1; }
clang -O1 -fno-inline -g -emit-llvm -c build/mut/reduce.c -o build/mut/reduce.bc
cp template.saw build/mut/template.saw
cp Bridge.cry build/mut/
(cd build/mut && mkdir -p build && mv reduce.bc build/ && saw template.saw > saw.log 2>&1) || true
last=$(grep '^step:' build/mut/saw.log | tail -1)
if [ "$last" = "step: barrett_reduce" ] && grep -qi 'counterexample\|Proof failed\|invalid' build/mut/saw.log; then
  echo "mutant rounding-constant: caught at $last"
else
  echo "mutant rounding-constant: NOT CAUGHT at the expected step (last: $last)"; exit 1
fi
echo "RESULT: proof passed and the mutant failed at the expected step"
