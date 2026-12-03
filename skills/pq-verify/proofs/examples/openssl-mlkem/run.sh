#!/usr/bin/env bash
# usage: proofs/examples/openssl-mlkem/run.sh [--mutants] [proof.saw ...]
#        (default: a1_ntt.saw a1_reduce.saw a1_codec.saw a1_modcheck.saw
#         a1_compress.saw a1_mult.saw a1_sample.saw a1_kpke.saw)
#        JOBS=3 runs up to 3 SAW proofs, Cryptol checks and mutants at once.
#        --mutants runs mutants.sh after the proofs.
# Compiles OpenSSL's crypto/ml_kem/ml_kem.c (portable C backend) to LLVM
# bitcode, checks every lemma the SAW scripts admit with Cryptol `:exhaust`,
# and runs each SAW proof against the Cryptol spec in sources/cryptol-specs.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=${PQ_VERIFY_HOME:-$(cd "$HERE/../../.." && pwd)}
OPENSSL="${OPENSSL_SRC:-${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/openssl}"
SAW_BIN="${SAW_BIN:-$(dirname "$(command -v cryptol || echo /cryptol-not-found/x)")}"
[ -x "$SAW_BIN/cryptol" ] || { echo "cryptol not found: put the SAW bin directory (saw, cryptol, solvers) on PATH or set SAW_BIN"; exit 1; }
export PATH="$SAW_BIN:$PATH"
export CRYPTOLPATH="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs:$HERE"
JOBS="${JOBS:-1}"
mutants=0
if [ "${1:-}" = --mutants ]; then mutants=1; shift; fi

mkdir -p "$HERE/build"
(cd "$OPENSSL" && clang -std=c11 -O1 -fno-inline -g -emit-llvm -c \
    -I include -I . -I crypto/ml_kem \
    crypto/ml_kem/ml_kem.c -o "$HERE/build/ml_kem.bc")
echo "openssl $(git -C "$OPENSSL" rev-parse HEAD)  spec $(git -C "${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs" rev-parse HEAD)"
echo "$(saw --version | head -1)  $(cryptol --version | head -1)  $(clang --version | head -1)"

cd "$HERE"
# The spec marks the byte codecs and Compress private; copy them out verbatim.
python3 -I extract_private.py "${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs/Primitive/Asymmetric/KEM/ML_KEM/Specification.cry" SpecPrivate.cry
# The sampling, hash and K-PKE definitions are private too (a1_sample.saw,
# a1_kpke.saw); copy them the same way.
SPEC="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs/Primitive/Asymmetric/KEM/ML_KEM"
python3 -I a1_sample_extract.py "$SPEC/Specification.cry" a1_SpecSampling.cry
python3 -I a1_kpke_extract.py "$SPEC/Specification.cry" "$SPEC/Instantiations/ML_KEM1024.cry" a1_SpecKPKE.cry
proofs=("$@")
[ ${#proofs[@]} -eq 0 ] && proofs=(a1_ntt.saw a1_reduce.saw a1_codec.saw a1_modcheck.saw a1_compress.saw a1_mult.saw
                                   a1_sample.saw a1_kpke.saw)

exhaust() {  # module property...
    local mod=$1; shift
    for p in "$@"; do
        out=$(cryptol -c ":m $mod" -c ":exhaust $p" 2>&1 | tail -1)
        echo "$mod.$p: $out"
        [ "$out" = "Q.E.D." ] || { echo "admitted lemma $mod.$p FAILED"; exit 1; }
    done
}
# a1_modcheck.saw ties decode12Valid to FIPS 203's literal modulus check.
# It admits rtBv (checked here) and must fail with the bound moved to 3330.
modcheck_lemmas() {
    out=$(cryptol -c ':m ModCheck' -c ':exhaust rtBv' 2>&1 | tail -1)
    echo "ModCheck.rtBv: $out"
    [ "$out" = "Q.E.D." ] || { echo "admitted lemma ModCheck.rtBv FAILED"; exit 1; }
    sed 's/(\\b -> decode12Valid b == fipsCheck b)/(\\b -> all (\\f -> f < 3330) (fields12 b) == fipsCheck b)/; s/{{ \\b -> decode12Valid b == fipsCheck b }}/{{ \\b -> all (\\f -> f < 3330) (fields12 b) == fipsCheck b }}/' a1_modcheck.saw > build/a1_modcheck_neg.saw
    cmp -s a1_modcheck.saw build/a1_modcheck_neg.saw && { echo "modcheck negative control: sed matched nothing"; exit 1; }
    neg=$( (saw build/a1_modcheck_neg.saw 2>&1 || true) | grep -c 'unsolved subgoal')
    [ "$neg" -ge 1 ] && echo "modcheck negative control (bound 3330): fails as it must" \
        || { echo "modcheck negative control did NOT fail"; exit 1; }
}
if printf '%s\n' "${proofs[@]}" | grep -q 'modcheck'; then
    echo "== admitted lemma and negative control for a1_modcheck.saw"
    modcheck_lemmas
fi
if printf '%s\n' "${proofs[@]}" | grep -q 'codec\|kpke'; then
    echo "== admitted lemmas for a1_codec.saw and a1_kpke.saw (encOK)"
    exhaust Codec encOKx decOKx
fi
if printf '%s\n' "${proofs[@]}" | grep -q 'compress'; then
    echo "== mirror-to-spec checks for a1_compress.saw"
    exhaust Compress compress1OK compress5OK compress11OK decompress1OK decompress5OK decompress11OK
fi

if printf '%s\n' "${proofs[@]}" | grep -q 'mult\|kpke'; then
    # a1_mult.saw proves its glue at the Integer instance with the carrier
    # facts as hypotheses; these are their Z q instances (about 1 s), then a
    # negative control that must fail, then random and worst-case checks of
    # the assembled relation against the spec.
    echo "== Z q carrier facts and spec spot checks for a1_mult.saw"
    out=$(cryptol -c ':m Mult' -c ':set prover=z3' -c ':prove zextOkX' -c ':prove prodHomX' \
        -c ':prove mulHomX' -c ':prove addHomX' -c ':prove qZeroX' -c ':prove assocX' \
        -c ':exhaust gammaOkX' -c ':set tests=20' -c ':check multSpecCheck' -c ':check multAddSpecCheck' \
        -c ':check innerSpecCheck' -c ':prove innerSpecWorst' 2>&1 | grep -cE '^Q\.E\.D\.|^Testing\.\.\. Passed' || true)
    # 6 :prove, gammaOkX (prints a Passed line and Q.E.D.), 3 :check, 1 :prove.
    echo "carrier facts and spot checks: $out of 12 success lines"
    [ "$out" = 12 ] || { echo "a1_mult.saw carrier facts FAILED"; exit 1; }
    neg=$(cryptol -c ':m Mult' -c ':set prover=z3' \
        -c ':prove \(x : [16]) (y : [16]) -> toZ32 (zext x * zext y) == toZ16 x * toZ16 y + 1' 2>&1 | grep -c '^Counterexample' || true)
    [ "$neg" = 1 ] || { echo "negative control (prodHom + 1) did not fail"; exit 1; }
    echo "negative control (prodHom + 1) fails as expected"
fi

if printf '%s\n' "${proofs[@]}" | grep -q 'ntt\|kpke'; then
    # a1_ntt_math.saw admits these; check them with Cryptol's evaluator. The
    # enumeration takes about 35 minutes on 5 cores, so a pass is cached
    # against the hash of Mirror.cry and Hom.cry.
    stamp="build/admitted-lemmas.ok"
    want=$(cat Mirror.cry Hom.cry | sha256sum | cut -d' ' -f1)
    if [ "$(cat "$stamp" 2>/dev/null)" = "$want" ]; then
        echo "== admitted lemmas: cached pass for $want"
    else
        echo "== admitted lemmas: exhaustive hom lemmas and recip 128"
        rm -f "$stamp"
        for lemma in addOKx subOKx mulcOKx wideOKx diffOKx; do
            cryptol -c ':m Hom' -c ":exhaust $lemma" > "build/$lemma.log" 2>&1 &
        done
        wait
        for lemma in addOKx subOKx mulcOKx wideOKx diffOKx; do
            out=$(tail -1 "build/$lemma.log")
            echo "$lemma: $out"
            [ "$out" = "Q.E.D." ] || { echo "admitted lemma $lemma FAILED"; exit 1; }
        done
        out=$(cryptol -c ':m Layers' -c 'recip (128 : Z 3329) == 3303' 2>&1 | tail -1)
        echo "recip 128 == 3303: $out"
        [ "$out" = "True" ] || { echo "admitted lemma recip128 FAILED"; exit 1; }
        echo "$want" > "$stamp"
    fi
fi

if printf '%s\n' "${proofs[@]}" | grep -q 'sample'; then
    # a1_sample.saw's mirrors against FIPS 203 Algorithms 7 and 8 (proofs,
    # tests and a negative control, each labelled), then the K = 4 bound:
    # matrix_expand without the precondition that the first four blocks
    # fill every entry must fail.
    echo "== sampling links (a1_sample_check.sh)"
    JOBS=$JOBS ./a1_sample_check.sh || { echo "a1_sample_check.sh FAILED"; exit 1; }
    python3 -I - a1_sample_specs.saw build/a1_sample_neg_specs.saw <<'EOF'
import sys
src, dst = sys.argv[1:]
text = open(src).read()
pre = "    llvm_precond {{ and [ entryFills (rho # [i, j]) | i <- [0 .. 3], j <- [0 .. 3] ] }};\n"
assert text.count(pre) == 1, "negative control: precondition line not found"
open(dst, "w").write(text.replace(pre, ""))
EOF
    cat > build/a1_sample_neg.saw <<'EOF'
import "a1_Sample.cry";
m <- llvm_load_module "ml_kem.bc";
include "../a1_sample_evp.saw";
include "a1_sample_neg_specs.saw";
sample_ov <- llvm_unsafe_assume_spec m "sample_scalar" (sample_spec true);
llvm_verify m "matrix_expand" (concat evp_ovs [sample_ov]) false expand_spec
    (w4_unint_z3 ["entry", "entryFills", "blocksUsed", "xofBlocks"]);
print "NEGATIVE CONTROL PASSED";
EOF
    neg=$( (saw build/a1_sample_neg.saw 2>&1 || true) | grep -c 'Subgoal failed: matrix_expand' || true)
    [ "$neg" -ge 1 ] && echo "sampling negative control (no K-block precondition): fails as it must" \
        || { echo "sampling negative control did NOT fail"; exit 1; }
fi
if printf '%s\n' "${proofs[@]}" | grep -q 'kpke'; then
    echo "== K-PKE per-coefficient facts and spec checks (a1_kpke_check.sh)"
    JOBS=$JOBS ./a1_kpke_check.sh || { echo "a1_kpke_check.sh FAILED"; exit 1; }
fi

# The proofs, up to JOBS at once; each log is printed in list order.
mkdir -p build/logs
run_proof() { saw "$1" > "build/logs/$1.log" 2>&1; echo $? > "build/logs/$1.rc"; }
export -f run_proof
printf '%s\n' "${proofs[@]}" | xargs -d '\n' -P "$JOBS" -I{} bash -c 'run_proof "$1"' _ {}
status=0
for proof in "${proofs[@]}"; do
    echo "== $proof"
    cat "build/logs/$proof.log"
    [ "$(cat "build/logs/$proof.rc")" = 0 ] || { echo "$proof FAILED"; status=1; }
done
if [ $mutants = 1 ]; then
    echo "== mutants (mutants.sh)"
    JOBS=$JOBS ./mutants.sh || status=1
fi
exit $status
