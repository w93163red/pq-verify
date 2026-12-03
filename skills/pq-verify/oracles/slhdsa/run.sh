#!/usr/bin/env bash
# usage: oracles/slhdsa/run.sh [extra args for run_acvp.py, e.g. --s-sigmax 3]
# Runs fips205.py on every NIST ACVP SLH-DSA case (keyGen, sigGen, sigVer; about 2 minutes on
# 8 workers), then a negative control: a copy with one ADRS type constant changed must fail
# the keyGen cases. Needs `python3 -I fetch/sources.py ACVP-Server`. Writes $PQ_VERIFY_WORK/oracle-slhdsa/acvp.tsv.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
ACVP=${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/ACVP-Server
B=${PQ_VERIFY_WORK:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/work}/oracle-slhdsa
pin=$(python3 -I -c 'import json,sys; print({s["name"]: s["sha"] for s in json.load(open(sys.argv[1]))["sources"]}["ACVP-Server"])' "$ROOT/fetch/sources.json")
[ "$(git -C "$ACVP" rev-parse HEAD)" = "$pin" ] || { echo "$ACVP is not at the pinned commit: run python3 -I fetch/sources.py ACVP-Server"; exit 1; }
rm -rf "$B"; mkdir -p "$B"
echo "ACVP-Server $(git -C "$ACVP" rev-parse --short HEAD) | $(python3 --version)"
status=0

echo "######## 1. NIST ACVP SLH-DSA"
python3 -I "$HERE/run_acvp.py" "$B/acvp.tsv" --workers "${JOBS:-8}" "$@" || status=1

echo "######## 2. negative control: WOTS_PK address type 1 -> 2 in a copy of fips205.py"
mkdir -p "$B/neg"; cp -r "$HERE/Crypto" "$HERE/fips205.py" "$HERE/test_slhdsa.py" "$HERE/run_acvp.py" "$B/neg/"
sed -i 's/^    WOTS_PK     = 1$/    WOTS_PK     = 2/' "$B/neg/fips205.py"
if cmp -s "$HERE/fips205.py" "$B/neg/fips205.py"; then echo "negative control: mutation did not apply"; status=1
elif PQ_VERIFY_HOME=$ROOT PQ_VERIFY_SOURCES=$(dirname "$ACVP") python3 -I "$B/neg/run_acvp.py" "$B/neg/acvp.tsv" --kinds keyGen > "$B/neg.log" 2>&1; then
  echo "negative control: NOT CAUGHT"; status=1
else echo "negative control: caught ($(grep '^TOTAL' "$B/neg/acvp.tsv" | tr '\t' ' '))"; fi
if [ "$status" = 0 ]; then echo "RESULT: all SLH-DSA oracle checks passed"; else echo "RESULT: FAIL"; fi
exit "$status"
