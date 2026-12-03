#!/usr/bin/env bash
# Cryptol checks that link the sampling mirrors (a1_Sample.cry, proved
# equal to the C by a1_sample.saw) to FIPS 203 Algorithms 7 and 8 as
# cryptol-specs states them (a1_SpecSampling.cry, copied verbatim by
# a1_sample_extract.py). usage: a1_sample_check.sh [name ...]
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=${PQ_VERIFY_HOME:-$(cd "$HERE/../../.." && pwd)}
SAW_BIN="${SAW_BIN:-$(dirname "$(command -v cryptol || echo /cryptol-not-found/x)")}"
[ -x "$SAW_BIN/cryptol" ] || { echo "cryptol not found: put the SAW bin directory (saw, cryptol, solvers) on PATH or set SAW_BIN"; exit 1; }
export PATH="$SAW_BIN:$PATH"
export CRYPTOLPATH="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs:$HERE"
command -v cryptol > /dev/null || { echo "cryptol not found"; exit 1; }
LOG="$HERE/build/a1_sample_check"
JOBS="${JOBS:-3}"
MODULE=a1_Sample.cry
mkdir -p "$LOG"

# name|kind|command. kind: proof (:prove / :exhaust over every input),
# concrete (a closed property, evaluated once), random (:check, a test,
# not a proof), negative (a false statement that must give a
# counterexample, so a harness that always passes is caught). The output
# labels each line with its kind.
checks=(
    "cbdBitsOk|proof|:prove cbdBitsOk"
    "cbdCoeff|proof|:exhaust cbdCoeff"
    "cbdSpecOk|proof|:prove cbdSpecOk"
    "cbdRange|proof|:prove cbdRange"
    "stepIsAlg7|proof|:prove stepIsAlg7"
    "countOk|random|:set tests=30\n:check countOk"
    "stepRange|proof|:prove stepRange"
    "entryRange|random|:set tests=30\n:check entryRange"
    "seedNeeds4|concrete|:prove seedNeeds4"
    "sampleIsAlg7|random|:set tests=30\n:check sampleIsAlg7"
    "sampleLowAccept|random|:set tests=30\n:check sampleLowAccept"
    "streamRandom|random|:set tests=100\n:check streamRandom"
    "streamLowAccept|random|:set tests=100\n:check streamLowAccept"
    "seedOk|random|:set tests=20\n:check seedOk"
    "cbdCoeffNeg|negative|:exhaust cbdCoeffNeg"
)

run() {
    IFS='|' read -r name kind cmd <<<"$1"
    printf ':l %s\n:set prover=z3\n%b\n' "$MODULE" "$cmd" > "$LOG/$name.icry"
    start=$(date +%s)
    (cd "$HERE" && cryptol -b "$LOG/$name.icry") > "$LOG/$name.log" 2>&1
    echo "$(( $(date +%s) - start ))" > "$LOG/$name.secs"
}
export -f run
export HERE LOG MODULE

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
    if [ "$kind" = negative ]; then
        grep -q 'Counterexample' "$LOG/$name.log" && ! grep -q 'error' "$LOG/$name.log" && ok=1 || ok=0
    elif grep -q 'Counterexample\|FAILED\|error' "$LOG/$name.log"; then ok=0
    elif [ "$kind" = random ]; then grep -q 'Passed [0-9]* tests' "$LOG/$name.log" && ok=1 || ok=0
    else grep -q '^Q.E.D.' "$LOG/$name.log" && ok=1 || ok=0
    fi
    if [ $ok -eq 1 ]; then
        case $kind in
            proof) echo "Q.E.D. $name: proved (${secs}s)";;
            concrete) echo "OK $name: evaluated on its fixed input (${secs}s)";;
            negative) echo "FAILS AS IT MUST $name: negative control (${secs}s)";;
            random) echo "TESTED $name: $(grep -o 'Passed [0-9]* tests' "$LOG/$name.log" | tail -1), random, not a proof (${secs}s)";;
        esac
    else
        echo "FAILED $name"; grep -v '^Loading\|warning\|Unused\|shadows\|Cryptol.cry\|^ *$' "$LOG/$name.log" | tail -15
        status=1
    fi
done
exit $status
