#!/usr/bin/env bash
# usage: <pq-verify skill dir>/selftest.sh
# Checks that the toolkit works on this machine. Fetches the spec texts and the ACVP vectors,
# validates the three Python oracles (each with its negative control), and runs the
# differential test with every adapter example whose compiler is present: Python always,
# C with OpenSSL 3.5 headers, Go 1.27 or later. A few minutes. Cryptol, SAW and the optional
# oracle cross-checks have their own run.sh scripts (see README.md).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
cd "$ROOT"
export PQ_VERIFY_WORK=${PQ_VERIFY_WORK:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/work}
OUT=$PQ_VERIFY_WORK/selftest-adapters
fetch/refs.sh > /dev/null
python3 -I fetch/sources.py ACVP-Server
status=0
step() {  # step <label> <command...>
  echo "== $1"; shift
  if out=$("$@" 2>&1); then echo "$out" | grep -E 'negative control|^caught|NOT CAUGHT|^RESULT'
  else echo "$out" | tail -20; status=1; fi
}
step "SLH-DSA oracle" oracles/slhdsa/run.sh
step "LMS oracle" oracles/lms/run.sh
step "XMSS oracle" oracles/xmss/run.sh
PY="python3 -I $ROOT/difftest/adapters/python/adapter.py"
step "difftest lms, Python adapter" env ADAPTER="$PY" difftest/run.sh lms --random 5
step "difftest xmss, Python adapter" env ADAPTER="$PY" difftest/run.sh xmss
step "difftest slhdsa, Python adapter" env ADAPTER="$PY" difftest/run.sh slhdsa --param SLH-DSA-SHA2-128f --param SLH-DSA-SHAKE-128f --random 2

C=difftest/adapters/c-openssl
if command -v cc > /dev/null && grep -q OSSL_KEM_PARAM_IKME /usr/include/openssl/core_names.h 2> /dev/null; then
  mkdir -p "$OUT" && cc -O2 -o "$OUT/c-openssl" "$C/adapter.c" -lcrypto
  for alg in mlkem mldsa; do step "difftest $alg, C adapter (OpenSSL)" env ADAPTER="$OUT/c-openssl" difftest/run.sh $alg; done
  step "difftest slhdsa, C adapter (OpenSSL)" env ADAPTER="$OUT/c-openssl" difftest/run.sh slhdsa --param SLH-DSA-SHA2-128f
else echo "== C adapter skipped (needs cc and OpenSSL 3.5 headers)"; fi

G=difftest/adapters/go-stdlib
if command -v go > /dev/null && mkdir -p "$OUT" && (cd "$G" && GOTOOLCHAIN=local go build -o "$OUT/go-stdlib" . 2> /dev/null); then
  for alg in mlkem mldsa; do step "difftest $alg, Go adapter" env ADAPTER="$OUT/go-stdlib" difftest/run.sh $alg; done
else echo "== Go adapter skipped (needs Go 1.27 or later)"; fi

[ "$status" = 0 ] && echo "SELFTEST: all passed" || echo "SELFTEST: FAILED"
exit "$status"
