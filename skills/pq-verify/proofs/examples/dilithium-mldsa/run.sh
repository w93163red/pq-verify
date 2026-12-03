#!/usr/bin/env bash
# usage: proofs/examples/dilithium-mldsa/run.sh
# Builds pq-crystals/dilithium ref/ (ML-DSA-87, DILITHIUM_MODE 5) reduce.c,
# ntt.c and rounding.c to LLVM bitcode and reruns every proof:
#   a27_code.saw          C == bit-exact mirror (Model.cry)
#   a27_lemmas.saw        mirror meaning in Z q / FIPS 204, pass glue
#   build/a27_mulmont_*   one Montgomery-multiplication lemma per table constant
#   a27_packing.saw   poly.c packers == FIPS 204 SimpleBitPack / BitPack
#   bits20            Cryptol :exhaust of the one lemma a27_packing.saw admits
#   spec              Cryptol: Algorithms 41/42 restated == cryptol-specs' NTT / NTTInv
#   a27_unpack.saw        poly.c decoders == SimpleBitUnpack / BitUnpack
#   a27_unpack_keys.saw   packing.c pk/sk coders == pkEncode/pkDecode/skEncode/skDecode
#   a27_acc.saw           poly_pointwise_montgomery, polyvecl_pointwise_acc_montgomery
#                         == 2^-32 MultiplyNTT and its sum over l
#   a27_hint_agree.sh     bounded HintBitUnpack restatement == cryptol-specs' (testing)
#   a27_hint.saw          pack_sig == sigEncode on 6 concrete hints (testing)
#   a27_sample.saw        sampling: stream inits, rej_* (short buffers), gamma1,
#                         poly_challenge (3 rejection patterns), ExpandA/S/Mask wrappers
#   a27_sample_cases.saw  poly_uniform, poly_uniform_eta, one proof per first count c1
#   a27_sample_neg.saw    negative controls for the XOF block bounds (must fail)
#   a27_sample_check.sh   Cryptol: sampling mirrors == FIPS 204 Algorithms 29-34
# JOBS (default 6) caps parallel steps.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=${PQ_VERIFY_HOME:-$(cd "$HERE/../../.." && pwd)}
DILITHIUM="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/dilithium"
SAW_BIN="${SAW_BIN:-$(dirname "$(command -v cryptol || echo /cryptol-not-found/x)")}"
[ -x "$SAW_BIN/cryptol" ] || { echo "cryptol not found: put the SAW bin directory (saw, cryptol, solvers) on PATH or set SAW_BIN"; exit 1; }
export CVC5_REAL="$SAW_BIN/cvc5"
export PATH="$HERE/bin:$SAW_BIN:$PATH"
export CRYPTOLPATH="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs:$ROOT/acvp/mldsa-cryptol/extra:$HERE"
cd "$HERE"
mkdir -p build

echo "target pq-crystals/dilithium pq-crystals/dilithium $(git -C "$DILITHIUM" rev-parse HEAD)"
echo "spec   cryptol-specs         $(git -C "${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs" rev-parse HEAD)"
echo "$(saw --version | head -1); $(cryptol --version | head -1); $(clang --version | head -1)"
echo "$("$CVC5_REAL" --version | head -1); $(z3 --version); $(yices --version | head -1); bitwuzla $(bitwuzla --version)"

# -O0 -fwrapv: at -O1 clang marks the 32x32->64 products `mul nsw`, and SAW
# spends minutes per poison check (1024 per ntt call). -fwrapv drops nsw
# from the int32 adds; Lemmas.cry bounds show they never overflow on the
# inputs the theorems cover.
for f in reduce ntt rounding poly; do
    clang -std=c99 -O0 -fwrapv -g -emit-llvm -c -DDILITHIUM_MODE=5 -I "$DILITHIUM/ref" \
        "$DILITHIUM/ref/$f.c" -o "build/$f.bc"
done
llvm-link-21 build/reduce.bc build/ntt.bc build/rounding.bc -o build/dilithium.bc
mkdir -p build/a27h
for f in packing polyvec; do
    clang -std=c99 -O0 -fwrapv -g -emit-llvm -c -DDILITHIUM_MODE=5 -I "$DILITHIUM/ref" \
        "$DILITHIUM/ref/$f.c" -o "build/a27h/$f.bc"
done
llvm-link-21 build/poly.bc build/a27h/packing.bc -o build/a27h/hint.bc
llvm-link-21 build/poly.bc build/a27h/polyvec.bc build/reduce.bc -o build/a27h/acc.bc
# Sampling layer: poly.c, polyvec.c, symmetric-shake.c (+ reduce, ntt, rounding
# for polyvec.c's other functions) on one module; fips202.c stays out (its
# functions are the TRUSTED overrides of a27_sample_setup.saw).
mkdir -p build/a27s
for f in poly polyvec symmetric-shake reduce ntt rounding; do
    clang -std=c99 -O0 -fwrapv -g -emit-llvm -c -DDILITHIUM_MODE=5 -I "$DILITHIUM/ref" \
        "$DILITHIUM/ref/$f.c" -o "build/a27s/$f.bc"
done
llvm-link-21 build/a27s/{poly,polyvec,symmetric-shake,reduce,ntt,rounding}.bc -o build/a27s/sample.bc
# Case drivers: c1 = 0 .. 256 for poly_uniform and poly_uniform_eta, 3 shards each.
for kind in uni eta; do
    for k in 0 1 2; do
        printf 'let case_uni = %s;\nlet case_list = [%s];\ninclude "../../a27_sample_cases.saw";\n' \
            "$([ $kind = uni ] && echo true || echo false)" "$(seq -s ', ' $k 3 256)" > "build/a27s/cases_${kind}_$k.saw"
    done
    printf 'let neg_uni = %s;\ninclude "../../a27_sample_neg.saw";\n' "$([ $kind = uni ] && echo true || echo false)" > "build/a27s/neg_$kind.saw"
done

leaked=$(for f in reduce ntt rounding poly packing polyvec symmetric-shake; do clang -E -DDILITHIUM_MODE=5 -I "$DILITHIUM/ref" "$DILITHIUM/ref/$f.c"; done \
    | grep -o '^# [0-9]* "/usr/include[^"]*"' | awk '{print $3}' | sort -u | tr '\n' ' ')
echo "system headers: $leaked"

python3 -I gen_mulmont.py 4

# step name | command | line that marks success. a27_packing.saw admits
# bitsOk`{20}; the bits20 step is its check, and the run fails without it.
declare -a NAMES CMDS MARKS
add() { NAMES+=("$1"); CMDS+=("$2"); MARKS+=("$3"); }
add code "saw a27_code.saw" "code.saw: all C functions equal their mirrors"
add lemmas "saw a27_lemmas.saw" "lemmas.saw: all lemmas proved"
for k in 0 1 2 3; do
    add "mulmont_$k" "saw build/a27_mulmont_$k.saw" "mulmont shard $k: .* steps proved"
done
add packing "saw a27_packing.saw" "packing.saw: all packers proved"
add bits20 "cryptol -c ':l Packing.cry' -c ':exhaust \\x -> bitsOk\`{20} x'" "^Q.E.D."
add spec_ntt "cryptol -c ':l Lemmas.cry' -c ':set prover=w4-z3' -c ':prove specNttOk'" "^Q.E.D."
add spec_inv "cryptol -c ':l Lemmas.cry' -c ':set prover=w4-z3' -c ':prove specInvOk'" "^Q.E.D."
add unpack "saw a27_unpack.saw" "unpack.saw: all decoders proved"
# a27_unpack_keys.saw admits t1Ok, etaOk, t0Ok (packing step) and t1UnOk,
# etaUnOk, t0UnOk (unpack step) by name; the run fails unless both pass.
add unpack_keys "saw a27_unpack_keys.saw" "unpack_keys.saw: pk and sk coders proved"
add acc "saw a27_acc.saw" "acc.saw: pointwise and accumulate proved"
add hint_agree "./a27_hint_agree.sh 1000" "^hint agreement: restatement"
add hint "saw a27_hint.saw" "hint.saw: pack_sig on 6 concrete hints matches cryptol-specs sigEncode"
# Sampling. a27_sample.saw uses poly_uniform / poly_uniform_eta in their
# general form, the union of the 257 case contracts the six cases_* steps
# prove; the run fails unless all of them pass. neg_* must FAIL at the squeeze
# past the block bound (a fill precondition left out).
add sample "saw +RTS -M8G -RTS a27_sample.saw" "sample.saw: sampling layer proved"
for kind in uni eta; do
    for k in 0 1 2; do
        add "cases_${kind}_$k" "cd build/a27s && saw +RTS -M8G -RTS cases_${kind}_$k.saw" "cases.saw: all cases proved, $kind "
    done
done
add neg_uni "cd build/a27s && saw +RTS -M8G -RTS neg_uni.saw; true" "No override specification applies for pqcrystals_dilithium_fips202_ref_shake128_squeezeblocks"
add neg_eta "cd build/a27s && saw +RTS -M8G -RTS neg_eta.saw; true" "No override specification applies for pqcrystals_dilithium_fips202_ref_shake256_squeezeblocks"
add sample_check "./a27_sample_check.sh" "^sample check: all links hold"

# At most JOBS at once.
JOBS="${JOBS:-6}"
t0=$(date +%s)
for i in "${!NAMES[@]}"; do
    while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n || true; done
    ( s=$(date +%s); bash -c "${CMDS[$i]}" > "build/${NAMES[$i]}.log" 2>&1; echo "exit $? $(( $(date +%s) - s ))s" >> "build/${NAMES[$i]}.log" ) &
done
wait

status=0
for i in "${!NAMES[@]}"; do
    log="build/${NAMES[$i]}.log"
    took=$(tail -1 "$log")
    if grep -q -- "${MARKS[$i]}" "$log"; then
        echo "PASS ${NAMES[$i]} ($took)"
    else
        echo "FAIL ${NAMES[$i]} ($took): $(grep -m1 -i -A3 'invalid\|error\|failed\|counterexample' "$log" | tr '\n' ' ' | cut -c1-300)"
        status=1
    fi
done
echo "wall $(( $(date +%s) - t0 ))s"
exit $status
