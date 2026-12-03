#!/usr/bin/env bash
# Cryptol checks linking the sampling mirrors (a27_sample.cry, tied to the C
# by a27_sample.saw and a27_sample_cases.saw) to FIPS 204 Algorithms 29-34
# as cryptol-specs states them (a27_sample_link.cry; a27_SpecSampling.cry is generated
# from cryptol-specs by a27_extract_sampling.py on every run).
# usage: a27_sample_check.sh [name ...]      JOBS (default 3) caps parallel runs.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=${PQ_VERIFY_HOME:-$(cd "$HERE/../../.." && pwd)}
SAW_BIN="${SAW_BIN:-$(dirname "$(command -v cryptol || echo /cryptol-not-found/x)")}"
[ -x "$SAW_BIN/cryptol" ] || { echo "cryptol not found: put the SAW bin directory (saw, cryptol, solvers) on PATH or set SAW_BIN"; exit 1; }
export CVC5_REAL="$SAW_BIN/cvc5"
export PATH="$HERE/bin:$SAW_BIN:$PATH"
export CRYPTOLPATH="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs:$ROOT/acvp/mldsa-cryptol/extra:$HERE"
command -v cryptol > /dev/null || { echo "cryptol not found"; exit 1; }
LOG="$HERE/build/a27s/check"
JOBS="${JOBS:-3}"
mkdir -p "$LOG"
python3 -I "$HERE/a27_extract_sampling.py" "${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs/Primitive/Asymmetric/Signature/ML_DSA/Specification.cry" "$HERE/a27_SpecSampling.cry" || exit 1

# name|kind|command. kind: proof (:prove / :exhaust, every input), random
# (:check, a test, not a proof), neg (a test that must find a counterexample).
checks=(
    "uniCandOk|proof|:set prover=z3\n:prove uniCandOk"
    "etaNibOk|proof|:exhaust etaNibOk"
    "nonce16Ok|proof|:exhaust nonce16Ok"
    "nonce8Ok|proof|:exhaust nonce8Ok"
    "uniCountStep|proof|:set prover=z3\n:prove uniCountStep"
    "etaCountStep|proof|:set prover=z3\n:prove etaCountStep"
    "uniStepT|random|:set tests=1000\n:check uniStepT"
    "etaStepT|random|:set tests=1000\n:check etaStepT"
    "uniStreamOk|random|:set tests=100\n:check uniStreamOk"
    "uniMasked|random|:set tests=100\n:check uniMasked"
    "uniForce6|random|:set tests=30\n:check uniForce6"
    "etaStreamOk|random|:set tests=100\n:check etaStreamOk"
    "etaMasked|random|:set tests=100\n:check etaMasked"
    "etaForce2|random|:set tests=30\n:check etaForce2"
    "chalStreamOk|random|:set tests=100\n:check chalStreamOk"
    "chalCross|random|:set tests=30\n:check chalCross"
    "patLink0|random|:set tests=30\n:check patLinkOk pat0"
    "patLinkScatter|random|:set tests=30\n:check patLinkOk patScatter"
    "patLinkCross|random|:set tests=30\n:check patLinkOk patCross"
    "chalPatOk|random|:set tests=100\n:check chalPatOk"
    "chalTestFill|proof|:prove chalTestFill"
    "chalTestSwaps|proof|:prove chalTestSwaps"
    "shapeId0|proof|:set prover=z3\n:prove shapeId pat0"
    "shapeIdScatter|proof|:set prover=z3\n:prove shapeId patScatter"
    "shapeIdCross|proof|:set prover=z3\n:prove shapeId patCross"
    "seedUniOk|random|:set tests=5\n:check seedUniOk"
    "seedEtaOk|random|:set tests=5\n:check seedEtaOk"
    "seedGammaOk|random|:set tests=3\n:check seedGammaOk"
    "seedChalOk|random|:set tests=5\n:check seedChalOk"
    "expandMaskOk|random|:set tests=2\n:check expandMaskOk"
    "negUni|neg|:set tests=20\n:check negUni"
    "negChal|neg|:set tests=20\n:check negChal"
)

run() {
    IFS='|' read -r name kind cmd <<<"$1"
    printf ':l a27_sample_link.cry\n%b\n' "$cmd" > "$LOG/$name.icry"
    start=$(date +%s)
    (cd "$HERE" && timeout 3600 cryptol -b "$LOG/$name.icry") > "$LOG/$name.log" 2>&1
    echo "$(( $(date +%s) - start ))" > "$LOG/$name.secs"
}
export -f run
export HERE LOG

sel=()
for c in "${checks[@]}"; do
    name=${c%%|*}
    [ $# -gt 0 ] && [[ ! " $* " == *" $name "* ]] && continue
    sel+=("$c")
done
printf '%s\n' "${sel[@]}" | xargs -d '\n' -P "$JOBS" -I{} bash -c 'run "$1"' _ {}

status=0
for c in "${sel[@]}"; do
    IFS='|' read -r name kind cmd <<<"$c"
    secs=$(cat "$LOG/$name.secs")
    log="$LOG/$name.log"
    if [ "$kind" = neg ]; then
        if grep -q 'Counterexample\|FAILED for the following' "$log"; then echo "NEG $name: counterexample found, as required (${secs}s)"
        else echo "FAILED $name: negative control found no counterexample"; status=1; fi
        continue
    fi
    if grep -q 'Counterexample\|FAILED\|ERROR\|error' "$log"; then ok=0
    elif [ "$kind" = random ]; then grep -q 'Passed [0-9]* tests' "$log" && ok=1 || ok=0
    else grep -q '^Q.E.D.\|Passed [0-9]* tests' "$log" && grep -q '^Q.E.D.' "$log" && ok=1 || ok=0
    fi
    if [ $ok -eq 1 ]; then
        case $kind in
            proof) echo "Q.E.D. $name: proved (${secs}s)";;
            random) echo "TESTED $name: $(grep -o 'Passed [0-9]* tests' "$log" | tail -1), random, not a proof (${secs}s)";;
        esac
    else
        echo "FAILED $name"; grep -v '^Loading\|warning\|Unused\|shadows\|^ *$' "$log" | tail -8 | cut -c1-200
        status=1
    fi
done
[ $status -eq 0 ] && echo "sample check: all links hold"
exit $status
