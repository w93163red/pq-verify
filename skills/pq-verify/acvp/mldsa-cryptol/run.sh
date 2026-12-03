#!/bin/bash
# Runs the NIST ACVP ML-DSA-87 vectors against the cryptol-specs ML-DSA spec, plus one negative
# control (a keyGen vector with a changed pk digit must evaluate to False).
# usage: acvp/mldsa-cryptol/run.sh [jobs=8]
# ONLY=keyGen,negControl limits the run to those groups (the full run took about 70 minutes on
# 8 jobs; sigGen dominates). Needs fetch/sources.py ACVP-Server cryptol-specs, and cryptol in SAW_BIN.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
SOURCES="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}"
# Work in a copy, so the skill directory stays read-only.
D="${PQ_VERIFY_WORK:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/work}/mldsa-cryptol"; rm -rf "$D"; mkdir -p "$D"
cp "$HERE"/gen.py "$HERE"/run_one.sh "$HERE"/summarize.py "$D"/; cd "$D"
export PQ_VERIFY_SOURCES="$SOURCES"
J="${1:-8}"
SAW_BIN="${SAW_BIN:-$(dirname "$(command -v cryptol || echo /cryptol-not-found/x)")}"
[ -x "$SAW_BIN/cryptol" ] || { echo "cryptol not found: put the SAW bin directory (saw, cryptol, solvers) on PATH or set SAW_BIN"; exit 1; }
echo "cryptol-specs: $(git -C "$SOURCES/cryptol-specs" rev-parse HEAD)"
echo "ACVP-Server:   $(git -C "$SOURCES/ACVP-Server" rev-parse HEAD)"
export SAW_BIN
echo "cryptol: $("$SAW_BIN/cryptol" --version | head -1)"
rm -rf results tests; python3 -I gen.py
t0=$(date +%s)
awk -F'\t' -v g="${ONLY:-}" 'g == "" || index("," g ",", "," $1 ",")' tests/manifest.tsv > tests/run.tsv
[ -s tests/run.tsv ] || { echo "no tests selected (ONLY=${ONLY:-})"; exit 1; }
xargs -a tests/run.tsv -P "$J" -L1 ./run_one.sh
echo "wall: $(( $(date +%s) - t0 ))s"
python3 -I summarize.py
