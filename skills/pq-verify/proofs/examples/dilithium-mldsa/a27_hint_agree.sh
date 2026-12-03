#!/usr/bin/env bash
# usage: proofs/examples/dilithium-mldsa/a27_hint_agree.sh [tests]   (default 1000)
# a27_hint.cry's bounded HintBitUnpack restatement == cryptol-specs' HintBitUnpack on
# random valid encodings, valid encodings with one byte changed, random
# 83-byte strings, and 12 crafted boundary cases with their expected verdict.
# cryptol-specs' version recurses on a symbolic stop test, so no prover can evaluate
# it on a symbolic input; this is testing, not proof. hintNegControl must be
# refuted, so a harness that always passes is caught.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=${PQ_VERIFY_HOME:-$(cd "$HERE/../../.." && pwd)}
SAW_BIN="${SAW_BIN:-$(dirname "$(command -v cryptol || echo /cryptol-not-found/x)")}"
[ -x "$SAW_BIN/cryptol" ] || { echo "cryptol not found: put the SAW bin directory (saw, cryptol, solvers) on PATH or set SAW_BIN"; exit 1; }
export PATH="$SAW_BIN:$PATH"
export CRYPTOLPATH="${CRYPTOLPATH:-${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs:$ROOT/acvp/mldsa-cryptol/extra:$HERE}"
cd "$HERE"
n="${1:-1000}"
out=$(cryptol -c ':l a27_hint.cry' -c ":set tests=$n" \
    -c ':check hintAgreesValid' -c ':check hintAgreesPoke' -c ':check hintUnpackAgrees' \
    -c ':check validAccepted' -c ':prove hintCraftedOk' -c ':prove hintNegControl' 2>&1 || true)
echo "$out" | grep -E "Passed|FAIL|Q.E.D|Counterexample| = False|error" || true
passed=$(echo "$out" | grep -c "Passed $n tests" || true)
qed=$(echo "$out" | grep -c "^Q.E.D." || true)
neg=$(echo "$out" | grep -c "^hintNegControl = False" || true)
if [ "$passed" -eq 4 ] && [ "$qed" -eq 1 ] && [ "$neg" -eq 1 ]; then
    echo "hint agreement: restatement == cryptol-specs HintBitUnpack on 4 x $n random + 12 crafted inputs; negative control refuted"
else
    echo "hint agreement FAILED: passed=$passed/4 qed=$qed/1 negcontrol=$neg/1"; exit 1
fi
