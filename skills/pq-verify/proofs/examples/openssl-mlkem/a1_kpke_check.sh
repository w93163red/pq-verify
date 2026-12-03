#!/usr/bin/env bash
# Cryptol checks of the per-coefficient facts that the K-PKE glue
# (a1_kpke.saw, a1_KPKE.cry) takes as hypotheses, and random checks of the
# assembled relations against FIPS 203 Algorithms 13-15.
# usage: a1_kpke_check.sh [name ...]
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=${PQ_VERIFY_HOME:-$(cd "$HERE/../../.." && pwd)}
SAW_BIN="${SAW_BIN:-$(dirname "$(command -v cryptol || echo /cryptol-not-found/x)")}"
[ -x "$SAW_BIN/cryptol" ] || { echo "cryptol not found: put the SAW bin directory (saw, cryptol, solvers) on PATH or set SAW_BIN"; exit 1; }
export PATH="$SAW_BIN:$PATH"
export CRYPTOLPATH="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs:$HERE"
command -v cryptol > /dev/null || { echo "cryptol not found"; exit 1; }
LOG="$HERE/build/a1_kpke_check"
JOBS="${JOBS:-3}"
MODULE=a1_KPKE.cry
mkdir -p "$LOG"

# name|kind|command. kind: proof (:prove / :exhaust over every input),
# concrete (a closed property, evaluated once), random (:check, a test,
# not a proof), negative (a false statement that must give a
# counterexample, so a harness that always passes is caught). The output
# labels each line with its kind.
checks=(
    "decomp11Ok|proof|:exhaust decomp11Ok"
    "decomp5Ok|proof|:exhaust decomp5Ok"
    "cmp1Ok|proof|:exhaust cmp1Ok"
    "subOk0|proof|:exhaust subOkSlice 0"
    "subOk1|proof|:exhaust subOkSlice 1"
    "subOk2|proof|:exhaust subOkSlice 2"
    "subOk3|proof|:exhaust subOkSlice 3"
    "add0|proof|:exhaust addOkSlice 0"
    "add1|proof|:exhaust addOkSlice 1"
    "add2|proof|:exhaust addOkSlice 2"
    "add3|proof|:exhaust addOkSlice 3"
    "ddOk|proof|:exhaust ddOk"
    "cmp11Ok|proof|:exhaust cmp11Ok"
    "cmp5Ok|proof|:exhaust cmp5Ok"
    "decRandom|random|:set tests=10\n:check decRandom"
    "encRandom|random|:set tests=5\n:check encRandom"
    "keyRandom|random|:set tests=3\n:check keyRandom"
    "cmp1Neg|negative|:exhaust cmp1Neg"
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
