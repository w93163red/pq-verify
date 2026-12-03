#!/usr/bin/env bash
# usage: oracles/lms/run.sh            validate lms.py (RFC 8554 Appendix F, every NIST ACVP LMS case,
#                                      and a negative control); Python only, about a minute
#        XCHECK=1 oracles/lms/run.sh   also cross-check against cisco/hash-sigs and Botan, built in
#                                      build/ from their pinned commits (needs gcc, g++, libcrypto;
#                                      about 10 minutes)
# Needs fetch/refs.sh and `python3 -I fetch/sources.py ACVP-Server` (plus hash-sigs botan for XCHECK).
# Output goes to stdout and build/run.out. The last line is RESULT: ...
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
SOURCES=${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}
REFS=${PQ_VERIFY_REFS:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/refs}
ACVP=$SOURCES/ACVP-Server
B=${PQ_VERIFY_WORK:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/work}/oracle-lms
JOBS=${JOBS:-8}
pin() { python3 -I -c 'import json,sys; print({s["name"]: s["sha"] for s in json.load(open(sys.argv[1]))["sources"]}[sys.argv[2]])' "$ROOT/fetch/sources.json" "$1"; }
rm -rf "$B"; mkdir -p "$B/acvp"
exec > >(tee "$B/run.out") 2>&1

[ -f "$REFS/rfc8554.txt" ] || { echo "missing $REFS/rfc8554.txt: run fetch/refs.sh"; exit 1; }
[ "$(git -C "$ACVP" rev-parse HEAD)" = "$(pin ACVP-Server)" ] || { echo "$ACVP is not at the pinned commit: run python3 -I fetch/sources.py ACVP-Server"; exit 1; }
for k in keyGen-1.0 sigGen-1.0 sigGen-SP800-208 sigVer-1.0 sigVer-SP800-208; do
  for f in prompt expectedResults; do
    cp "$ACVP/gen-val/json-files/LMS-$k/$f.json" "$B/acvp/LMS-$k-$f.json"
  done
done
echo "ACVP-Server $(git -C "$ACVP" rev-parse --short HEAD) | $(python3 --version)"
status=0

echo "######## 1. RFC 8554 Appendix F and NIST ACVP LMS (keyGen, sigGen, sigVer)"
python3 -I "$HERE/validate.py" "$REFS/rfc8554.txt" "$B/acvp" > "$B/validate.log" || status=1
sed -n '/^== tally/,$p' "$B/validate.log"; grep '^FAIL' "$B/validate.log" || true

echo "######## 2. negative control: a copy of lms.py with the LM-OTS checksum shift off by one must fail"
mkdir -p "$B/neg"; cp "$HERE/lms.py" "$HERE/validate.py" "$B/neg/"
sed -i 's/return u16(total << ots.ls)/return u16(total << max(ots.ls - 1, 0))/' "$B/neg/lms.py"
if cmp -s "$HERE/lms.py" "$B/neg/lms.py"; then echo "negative control: mutation did not apply"; status=1
elif python3 -I "$B/neg/validate.py" "$REFS/rfc8554.txt" "$B/acvp" > "$B/neg.log" 2>&1; then
  echo "negative control: NOT CAUGHT"; status=1
else echo "negative control: caught ($(grep '^TOTAL' "$B/neg.log"))"; fi

if [ "${XCHECK:-0}" = 1 ]; then
  for s in hash-sigs botan; do
    [ "$(git -C "$SOURCES/$s" rev-parse HEAD)" = "$(pin $s)" ] || { echo "$SOURCES/$s is not at the pinned commit: run python3 -I fetch/sources.py $s"; exit 1; }
  done
  mkdir -p "$B/hashsigs" "$B/botan/src"
  git -C "$SOURCES/hash-sigs" archive HEAD | tar -x -C "$B/hashsigs"
  HS_SRC="hss.c hss_alloc.c hss_aux.c hss_common.c hss_compute.c hss_generate.c hss_keygen.c hss_param.c
    hss_reserve.c hss_sign.c hss_sign_inc.c hss_thread_single.c hss_verify.c hss_verify_inc.c hss_derive.c
    hss_zeroize.c lm_common.c lm_ots_common.c lm_ots_sign.c lm_ots_verify.c lm_verify.c endian.c hash.c sha256.c"
  (cd "$B/hashsigs" && gcc -O2 -w -I. -include hss_common.h -o "$B/hashsigs_cli" $HS_SRC "$HERE/xcheck/hashsigs_cli.c" -lcrypto)
  git -C "$SOURCES/botan" archive HEAD | tar -x -C "$B/botan/src"
  (cd "$B/botan/src" && python3 -I ./configure.py --minimized-build --enable-modules=hss_lms,sha2_32,shake,system_rng \
     --disable-shared-library --without-documentation --build-targets=static --with-build-dir="$B/botan/bld" > "$B/botan/configure.log" \
   && make -f "$B/botan/bld/Makefile" -j"$JOBS" libs > "$B/botan/make.log")
  g++ -std=c++20 -O2 -w -I"$B/botan/bld/build/include/public" -I"$B/botan/bld/build/include/internal" \
    -o "$B/botan_lms" "$HERE/xcheck/botan_lms.cpp" "$B/botan/bld/libbotan-3.a" -pthread
  echo "hash-sigs $(pin hash-sigs) | botan $(pin botan) | $(gcc --version | head -1)"
  echo "######## 3. cross-check with cisco/hash-sigs (SHA-256 sets, HSS L = 1, 2, 3, 8)"
  python3 -I "$HERE/xcheck/xcheck_hashsigs.py" "$B/hashsigs_cli" || status=1
  echo "######## 4. cross-check with the Botan LMS layer (all four SP 800-208 hash families)"
  python3 -I "$HERE/xcheck/xcheck_botan.py" "$B/botan_lms" || status=1
fi
if [ "$status" = 0 ]; then echo "RESULT: all LMS oracle checks passed"; else echo "RESULT: FAIL (see FAIL lines above)"; fi
exit "$status"
