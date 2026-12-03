#!/usr/bin/env bash
# usage: oracles/xmss/run.sh            check xmss.py's parameter table against the RFC 8391 and
#                                       SP 800-208 texts, sign/verify self-consistency with mutations,
#                                       and a negative control; Python only, about a minute
#        XCHECK=1 oracles/xmss/run.sh   also cross-check on random inputs against XMSS/xmss-reference,
#                                       built in build/ from its pinned commit (needs gcc, libcrypto;
#                                       about 10 minutes with JOBS=8). BIG=1 adds XMSS-SHA2_16_256
#                                       (15 to 35 more minutes).
# Needs fetch/refs.sh (and `python3 -I fetch/sources.py xmss-reference` for XCHECK).
# ACVP has no XMSS vectors and RFC 8391 has none, so the cross-check is the external validation.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
SOURCES=${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}
REFS=${PQ_VERIFY_REFS:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/refs}
B=${PQ_VERIFY_WORK:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/work}/oracle-xmss
JOBS=${JOBS:-8}
pin() { python3 -I -c 'import json,sys; print({s["name"]: s["sha"] for s in json.load(open(sys.argv[1]))["sources"]}[sys.argv[2]])' "$ROOT/fetch/sources.json" "$1"; }
rm -rf "$B"; mkdir -p "$B"
exec > >(tee "$B/run.out") 2>&1

for f in rfc8391.txt sp800-208.txt; do [ -f "$REFS/$f" ] || { echo "missing $REFS/$f: run fetch/refs.sh"; exit 1; }; done
echo "$(python3 --version)"
status=0

echo "######## 1. parameter table vs RFC 8391 and SP 800-208 text; sign/verify self-consistency"
python3 -I "$HERE/validate.py" "$REFS/rfc8391.txt" "$REFS/sp800-208.txt" || status=1

echo "######## 2. negative control: a copy of xmss.py with the SP 800-208 OIDs shifted by one must fail"
mkdir -p "$B/neg"; cp "$HERE/xmss.py" "$HERE/validate.py" "$B/neg/"
sed -i 's/0x0D + 3 \* k + j/0x0E + 3 * k + j/' "$B/neg/xmss.py"
if cmp -s "$HERE/xmss.py" "$B/neg/xmss.py"; then echo "negative control: mutation did not apply"; status=1
elif python3 -I "$B/neg/validate.py" "$REFS/rfc8391.txt" "$REFS/sp800-208.txt" > "$B/neg.log" 2>&1; then
  echo "negative control: NOT CAUGHT"; status=1
else echo "negative control: caught ($(grep '^TOTAL' "$B/neg.log"))"; fi

if [ "${XCHECK:-0}" = 1 ]; then
  X=$SOURCES/xmss-reference
  [ "$(git -C "$X" rev-parse HEAD)" = "$(pin xmss-reference)" ] || { echo "$X is not at the pinned commit: run python3 -I fetch/sources.py xmss-reference"; exit 1; }
  mkdir -p "$B/xmssref"
  git -C "$X" archive HEAD | tar -x -C "$B/xmssref"
  XR_SRC="params.c hash.c fips202.c hash_address.c randombytes.c wots.c xmss.c xmss_core.c xmss_commons.c utils.c"
  (cd "$B/xmssref" && gcc -O2 -w -I. -o "$B/xmssref_cli" $XR_SRC "$HERE/xcheck/xmssref_cli.c" -lcrypto)
  echo "xmss-reference $(pin xmss-reference) | $(gcc --version | head -1)"
  echo "######## 3. cross-check with xmss-reference (every set with h/d <= 10)"
  python3 -I "$HERE/xcheck/xcheck_xmssref.py" "$B/xmssref_cli" --workers "$JOBS" || status=1
  if [ "${BIG:-0}" = 1 ]; then
    echo "######## 3b. cross-check with xmss-reference, XMSS-SHA2_16_256"
    python3 -I "$HERE/xcheck/xcheck_xmssref.py" "$B/xmssref_cli" --workers 1 --max-tree-h 16 --only XMSS-SHA2_16_256 || status=1
  fi
fi
if [ "$status" = 0 ]; then echo "RESULT: all XMSS oracle checks passed"; else echo "RESULT: FAIL (see FAIL lines above)"; fi
exit "$status"
