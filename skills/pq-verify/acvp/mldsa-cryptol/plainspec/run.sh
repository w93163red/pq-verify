#!/usr/bin/env bash
# usage: acvp/mldsa-cryptol/plainspec/run.sh [jobs=6]
# ACVP ML-DSA-87 keyGen vectors against the plain Specification.cry (not OptimizedSpecification).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
B=${SAW_BIN:-$(dirname "$(command -v cryptol || echo /cryptol-not-found/x)")}
[ -x "$B/cryptol" ] || { echo "cryptol not found: put the SAW bin directory on PATH or set SAW_BIN"; exit 1; }
T="${PQ_VERIFY_WORK:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/work}/mldsa-plainspec"
SOURCES="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}"
rm -rf "$T" && mkdir -p "$T"
python3 -I "$HERE/gen.py" "$T"
echo "cryptol-specs $(git -C "$SOURCES/cryptol-specs" rev-parse HEAD)  ACVP-Server $(git -C "$SOURCES/ACVP-Server" rev-parse HEAD)  $("$B/cryptol" --version | head -1)"
one() {
    cd "$T/$1" && printf ':m T\nresult\n' |
        CRYPTOLPATH="$SOURCES/cryptol-specs:$ROOT/acvp/mldsa-cryptol/extra:." timeout 1500 "$B/cryptol" -b /dev/stdin 2>&1 |
        tail -1 | sed "s/^/$1 /"
}
export -f one; export B ROOT T SOURCES
(cd "$T" && printf '%s\n' K* NEG) | xargs -P "${1:-6}" -I{} bash -c 'one {}' | sort > "$T/results.txt"
cat "$T/results.txt"
pass=$(grep -c '^K[0-9]* True$' "$T/results.txt"); total=$(grep -c '^K' "$T/results.txt")
neg=$(grep -c '^NEG False$' "$T/results.txt")
echo "keyGen vs Specification.cry: $pass/$total pass; negative control caught: $neg/1"
[ "$pass" = "$total" ] && [ "$neg" = 1 ]
