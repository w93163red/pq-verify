#!/usr/bin/env bash
# usage: acvp/mlkem-cryptol/run.sh [JOBS]   (default 8 parallel cryptol processes)
# Validates the Cryptol ML-KEM-1024 spec (cryptol-specs) against NIST ACVP vectors and
# against an independent transcription of FIPS 203 Algorithms 9-12 (Restate.cry).
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
JOBS="${1:-8}"
SOURCES="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}"
SAW_BIN="${SAW_BIN:-$(dirname "$(command -v cryptol || echo /cryptol-not-found/x)")}"
[ -x "$SAW_BIN/cryptol" ] || { echo "cryptol not found: put the SAW bin directory (saw, cryptol, solvers) on PATH or set SAW_BIN"; exit 1; }
export PATH="$SAW_BIN:$PATH"
B="${PQ_VERIFY_WORK:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/work}/mlkem-cryptol"
export CRYPTOLPATH="$SOURCES/cryptol-specs:$HERE:$B"
rm -rf "$B"; mkdir -p "$B"
echo "cryptol-specs $(git -C "$SOURCES/cryptol-specs" rev-parse HEAD)  $(cryptol --version | head -1)"
echo "ACVP-Server $(git -C "$SOURCES/ACVP-Server" rev-parse HEAD)"
python3 -I "$HERE/gen_acvp.py" "$SOURCES/ACVP-Server/gen-val/json-files" "$B" || exit 1

# ---- 1. ACVP vectors, concrete evaluation via :check, sharded round-robin
for s in $(seq 0 $((JOBS-1))); do echo ':l Vectors.cry' > "$B/shard$s.icry"; done
i=0
while IFS=$'\t' read -r name cat tc; do
  printf ':! echo "### %s"\n:check %s\n' "$name" "$name" >> "$B/shard$((i % JOBS)).icry"; i=$((i+1))
done < "$B/manifest.tsv"
start=$(date +%s)
for s in $(seq 0 $((JOBS-1))); do ( cd "$B" && cryptol -b shard$s.icry > shard$s.log 2>&1 ) & done
wait
echo "ACVP wall time $(( $(date +%s) - start ))s"
cat "$B"/shard*.log | awk '
  /^### /      { if (cur != "" && !seen) res[cur]="ERROR"; cur=$2; seen=0; next }
  /Passed 1 tests/ { res[cur]="PASS"; seen=1; next }
  /FAILED|Counterexample/ { res[cur]="FAIL"; seen=1; next }
  END { if (cur != "" && !seen) res[cur]="ERROR"; for (k in res) print k "\t" res[k] }' | sort > "$B/results.tsv"
# Typechecker 5 s timeouts under load are infrastructure errors, not verdicts: rerun those alone (max 3 tries).
for try in 1 2 3; do
  bad=$(awk -F'\t' '$2=="ERROR"{print $1}' "$B/results.tsv"); [ -z "$bad" ] && break
  echo "retry $try: $(echo $bad)"
  for n in $bad; do
    printf ':l Vectors.cry\n:check %s\n' "$n" > "$B/retry_$n.icry"
    ( cd "$B" && cryptol -b "retry_$n.icry" > "retry_$n.log" 2>&1 )
    if grep -q 'Passed 1 tests' "$B/retry_$n.log"; then r=PASS; elif grep -q 'FAILED' "$B/retry_$n.log"; then r=FAIL; else r=ERROR; fi
    sed -i "s/^$n\t.*/$n\t$r/" "$B/results.tsv"
  done
done
status=0
for cat in keygen encaps decaps ekcheck dkcheck; do
  tot=$(grep -c "^${cat}_" "$B/manifest.tsv")
  pass=$(grep -c "^${cat}_[0-9]*	PASS" "$B/results.tsv")
  echo "ACVP ML-KEM-1024 $cat: $pass/$tot pass"
  [ "$pass" = "$tot" ] || { status=1; grep "^${cat}_" "$B/results.tsv" | grep -v PASS | sed 's/^/  not passing: /'; }
done

# ---- 2. Restatement of FIPS 203 Algs 9-12 vs spec (SMT proofs)
cd "$HERE"
{ echo ':l Restate.cry'; echo ':set prover=z3'
  for p in ntt_eq inv_eq mul_eq bcm_eq; do echo ":! echo '### $p'"; echo ":prove $p"; done
  echo ":! echo '### bitrev7_ok'"; echo ':prove bitrev7_ok'; } > "$B/restate.icry"
cryptol -b "$B/restate.icry" > "$B/restate.log" 2>&1
awk '/^### /{cur=$2; next} /Q\.E\.D\./{print cur "\tPROVED"; next} /Counterexample|FAILED/{print cur "\tFAIL"}' "$B/restate.log" | sort -u > "$B/restate.tsv"
grep -h 'Elapsed' "$B/restate.log" | sed 's/^/  /'
for p in ntt_eq inv_eq mul_eq bcm_eq bitrev7_ok; do
  r=$(grep "^$p	" "$B/restate.tsv" | cut -f2); echo "restatement $p: ${r:-ERROR}"
  [ "$r" = PROVED ] || status=1
done

# ---- 3. Negative controls: a mutated restatement and a mutated vector must be caught
sed 's/zpow (bitrev7 i)/zpow (bitrev7 i + 1)/' Restate.cry | sed 's/^module Restate/module RestateBad/' > "$B/RestateBad.cry"
printf ':l RestateBad.cry\n:set prover=z3\n:prove ntt_eq\n' > "$B/neg1.icry"
cryptol -b "$B/neg1.icry" > "$B/neg1.log" 2>&1; grep -q 'Counterexample' "$B/neg1.log" && echo "negative control (mutated zeta index): caught" || { echo "negative control (mutated zeta index): NOT CAUGHT"; status=1; }
python3 -I - "$B/Vectors.cry" "$B/VectorsBad.cry" <<'P'
import sys,re
s=open(sys.argv[1]).read().replace("module Vectors","module VectorsBad")
m=re.search(r"property keygen_\d+ = .*?== \(\(split \(0x(\w)",s,re.S)
i=m.start(1); s=s[:i]+("0" if s[i]!="0" else "1")+s[i+1:]
open(sys.argv[2],"w").write(s)
P
name=$(grep -o 'property keygen_[0-9]*' "$B/VectorsBad.cry" | head -1 | cut -d' ' -f2)
printf ':l VectorsBad.cry\n:check %s\n' "$name" > "$B/neg2.icry"
cryptol -b "$B/neg2.icry" > "$B/neg2.log" 2>&1; grep -q '= False' "$B/neg2.log" && echo "negative control (flipped ek nibble): caught" || { echo "negative control (flipped ek nibble): NOT CAUGHT"; status=1; }
[ $status = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $status
