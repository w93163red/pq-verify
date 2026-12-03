#!/bin/bash
# usage: run_one.sh <group> <tcId> <relpath>; writes results/<group>_<tc>.res as "<True|False|ERROR> <seconds>"
D="$(cd "$(dirname "$0")" && pwd)"
export CRYPTOLPATH="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs"
CRY="${SAW_BIN:+$SAW_BIN/}cryptol"
mkdir -p "$D/results"
s=$(date +%s)
out=$(cd "$D/tests/$(dirname "$3")" && nice timeout 3600 "$CRY" -c result "$(basename "$3")" 2>&1)
e=$(date +%s)
r=$(printf '%s\n' "$out" | grep -x -E 'True|False' | tail -1)
[ -z "$r" ] && r=ERROR && printf '%s\n' "$out" > "$D/results/$1_$2.err"
echo "$r $((e-s))" > "$D/results/$1_$2.res"
