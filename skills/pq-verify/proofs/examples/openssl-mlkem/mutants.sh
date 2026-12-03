#!/usr/bin/env bash
# usage: proofs/examples/openssl-mlkem/mutants.sh [mutant-name ...]   (default: all)
#        JOBS=3 proofs/examples/openssl-mlkem/mutants.sh            (3 mutants at once)
# "Able to fail" check. Each mutant copies ml_kem.c into build/mut/<name>/,
# applies one deliberate break, compiles it, and reruns that function's
# proof file against the copy. The check passes only if SAW reports a
# failed subgoal for the mutated function (or, for a "+model" mutant, a
# failure at the expected glue step).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=${PQ_VERIFY_HOME:-$(cd "$HERE/../../.." && pwd)}
OPENSSL="${OPENSSL_SRC:-${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/openssl}"
SAW_BIN="${SAW_BIN:-$(dirname "$(command -v cryptol || echo /cryptol-not-found/x)")}"
[ -x "$SAW_BIN/cryptol" ] || { echo "cryptol not found: put the SAW bin directory (saw, cryptol, solvers) on PATH or set SAW_BIN"; exit 1; }
export PATH="$SAW_BIN:$PATH"
export CRYPTOLPATH="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs:$HERE"
MUT="$HERE/build/mut"
JOBS="${JOBS:-1}"
MUT_TIMEOUT="${MUT_TIMEOUT:-5400}"
mkdir -p "$MUT"

# name | proof file | mutated function | exact text to replace -> replacement
declare -A FILE FUNC OLD NEW MFILE MOLD MNEW STEP
add() { FILE[$1]=$2; FUNC[$1]=$3; OLD[$1]=$4; NEW[$1]=$5; }
# A "+model" mutant also edits a Cryptol model file the same way, so the
# C-to-mirror proof passes and the later step printed as "step: <STEP>" must
# fail. name | model file | exact text -> replacement | expected step prefix
add_model() { MFILE[$1]=$2; MOLD[$1]=$3; MNEW[$1]=$4; STEP[$1]=$5; }
add ntt-swap-zetas a1_ntt.saw ossl_ml_kem_scalar_ntt_generic \
    '0x001, 0x6c1, 0xa14, 0xcd9, 0xa52, 0x276, 0x769, 0x350,' \
    '0x001, 0x6c1, 0xa14, 0xcd9, 0xa52, 0x769, 0x276, 0x350,'
add ntt-drop-add-q a1_ntt.saw ossl_ml_kem_scalar_ntt_generic \
    '*peer++ = reduce_once(even - odd + kPrime);' \
    '*peer++ = reduce_once(even - odd);'
add invntt-skip-last-layer a1_ntt.saw ossl_ml_kem_scalar_inverse_ntt_generic \
    '} while ((offset <<= 1) < DEGREE);' \
    '} while ((offset <<= 1) < DEGREE / 2);'
add invntt-wrong-scale a1_ntt.saw scalar_mult_const \
    '#define INVERSE_DEGREE (ML_KEM_PRIME - 2 * 13)' \
    '#define INVERSE_DEGREE (ML_KEM_PRIME - 2 * 12)'
add reduce-short-shift a1_reduce.saw reduce \
    '#define BARRETT_SHIFT 24' \
    '#define BARRETT_SHIFT 20'
add reduce-once-wrong-bit a1_reduce.saw reduce_once \
    'uint16_t mask = constish_time_true(subtracted >> 15);' \
    'uint16_t mask = constish_time_true(subtracted >> 14);'
add encode-carry a1_codec.saw scalar_encode \
    'accum = element >> (64 - used);' \
    'accum = element >> (63 - used);'
add encode1-bit-order a1_codec.saw scalar_encode_1 \
    'out_byte |= bit0(s->c[i + j]) << j;' \
    'out_byte |= bit0(s->c[i + j]) << (7 - j);'
add decode-partial-mask a1_codec.saw scalar_decode \
    'mask = bitmask >> accum_bits;' \
    'mask = bitmask >> (accum_bits + 1);'
add decode12-nibble a1_codec.saw scalar_decode_12 \
    'int outOfRange1 = (*c++ = b1 | ((b2 & 0x0f) << 8)) >= kPrime;' \
    'int outOfRange1 = (*c++ = b1 | ((b2 & 0x07) << 8)) >= kPrime;'
add compress-rounding a1_compress.saw compress \
    'quotient += 1 & constant_time_lt_32(kHalfPrime, remainder);' \
    'quotient += 1 & constant_time_lt_32(kHalfPrime + 1, remainder);'
add decompress-rounding a1_compress.saw decompress \
    'return lower + (remainder >> (bits - 1));' \
    'return lower + (remainder >> bits);'
add mult-hi-operand a1_mult.saw scalar_mult_generic \
    '*curr++ = reduce(l0 * r1 + l1 * r0);' \
    '*curr++ = reduce(l0 * r1 + l1 * r1);'
add multadd-drop-acc a1_mult.saw scalar_mult_add_generic \
    '*c0 = reduce(*c0 + l0 * r0 + reduce(l1 * r1) * zetapow);' \
    '*c0 = reduce(l0 * r0 + reduce(l1 * r1) * zetapow);'
add inner-rhs-stuck a1_mult.saw inner_product_generic \
    'scalar_mult_add_generic(out, ++lhs, ++rhs);' \
    'scalar_mult_add_generic(out, ++lhs, rhs + 1);'
add mult-hi-plus1+model a1_mult.saw scalar_mult_generic \
    '*curr++ = reduce(l0 * r1 + l1 * r0);' \
    '*curr++ = reduce(l0 * r1 + l1 * r0 + 1);'
add_model mult-hi-plus1+model MultMirror.cry \
    'multHi a0 a1 b0 b1 = reduce (zext a0 * zext b1 + zext a1 * zext b0)' \
    'multHi a0 a1 b0 b1 = reduce (zext a0 * zext b1 + zext a1 * zext b0 + 1)' \
    'pair glue'

# Sampling (a1_sample.saw). sample_scalar has no mutant: its contract is
# assumed (a1_sample.saw says why).
add prf-ret a1_sample.saw prf \
    $'return EVP_DigestInit_ex(mdctx, key->shake256_md, NULL)\n        && single_keccak(out, len, in, ML_KEM_RANDOM_BYTES + 1, mdctx);' \
    $'return !(EVP_DigestInit_ex(mdctx, key->shake256_md, NULL)\n        && single_keccak(out, len, in, ML_KEM_RANDOM_BYTES + 1, mdctx));'
add cbd-bit a1_sample.saw cbd_2 \
    'value -= bitn(2, b) + bitn(3, b);' \
    'value -= bitn(2, b) + bitn(2, b);'
add gencbd-nonce a1_sample.saw gencbd_vector \
    $'input[ML_KEM_RANDOM_BYTES] = (*counter)++;\n        if (!cbd(out++, input' \
    $'input[ML_KEM_RANDOM_BYTES] = ++(*counter);\n        if (!cbd(out++, input'
add expand-ij a1_sample.saw matrix_expand \
    'input[ML_KEM_RANDOM_BYTES + 1] = j;' \
    'input[ML_KEM_RANDOM_BYTES + 1] = i;'

# K-PKE C level (a1_kpke_assumed.saw: the leaves a1_kpke.saw proves are
# assumed, every function below is proved).
KP=a1_kpke_assumed.saw
add sub-swap $KP scalar_sub \
    'lhs->c[i] = reduce_once(lhs->c[i] - rhs->c[i] + kPrime);' \
    'lhs->c[i] = reduce_once(rhs->c[i] - lhs->c[i] + kPrime);'
add vddn-stride $KP vector_decode_decompress_ntt \
    'for (; rank-- > 0; in += stride, ++out) {' \
    'for (; rank-- > 0; in += stride - 1, ++out) {'
add dec-v-offset $KP decrypt_cpa \
    'scalar_decode(&v, ctext + vinfo->u_vector_bytes, dv);' \
    'scalar_decode(&v, ctext + vinfo->u_vector_bytes - 1, dv);'
add gencbdntt-nonce $KP gencbd_vector_ntt \
    $'input[ML_KEM_RANDOM_BYTES] = (*counter)++;\n        if (!cbd(out, input' \
    $'input[ML_KEM_RANDOM_BYTES] = ++(*counter);\n        if (!cbd(out, input'
add add-operand $KP scalar_add \
    'lhs->c[i] = reduce_once(lhs->c[i] + rhs->c[i]);' \
    'lhs->c[i] = reduce_once(lhs->c[i] + lhs->c[i]);'
add vadd-rhs $KP vector_add \
    'scalar_add(lhs++, rhs++);' \
    'scalar_add(lhs++, rhs);'
add vcmp-first $KP vector_compress \
    'scalar_compress(a++, bits);' \
    'scalar_compress(a, bits);'
add venc-first $KP vector_encode \
    'scalar_encode(out, a++, bits);' \
    'scalar_encode(out, a, bits);'
add ddadd-half $KP scalar_decode_decompress_add \
    'static const uint16_t half_q_plus_1 = (ML_KEM_PRIME >> 1) + 1;' \
    'static const uint16_t half_q_plus_1 = (ML_KEM_PRIME >> 1);'
add mulintt-ar $KP matrix_mult_intt_generic \
    'scalar_mult_add_generic(out, m++, ++ar);' \
    'scalar_mult_add_generic(out, m++, ar++);'
add enc-e2-nonce $KP encrypt_cpa \
    'input[ML_KEM_RANDOM_BYTES] = counter;' \
    'input[ML_KEM_RANDOM_BYTES] = counter + 1;'
add hashg-ret $KP hash_g \
    $'return EVP_DigestInit_ex(mdctx, key->sha3_512_md, NULL)\n        && single_keccak(out, ML_KEM_SEED_BYTES, in, len, mdctx);' \
    $'return !(EVP_DigestInit_ex(mdctx, key->sha3_512_md, NULL)\n        && single_keccak(out, ML_KEM_SEED_BYTES, in, len, mdctx));'
add hashh-ret $KP hash_h \
    $'return EVP_DigestInit_ex(mdctx, key->sha3_256_md, NULL)\n        && single_keccak(out, ML_KEM_PKHASH_BYTES, in, len, mdctx);' \
    $'return !(EVP_DigestInit_ex(mdctx, key->sha3_256_md, NULL)\n        && single_keccak(out, ML_KEM_PKHASH_BYTES, in, len, mdctx));'
add tadd-row $KP matrix_mult_transpose_add_generic \
    'scalar_mult_add(out, mr = mc++, ar = a);' \
    'scalar_mult_add(out, mr = mc, ar = a);'
add genkey-z $KP genkey \
    'memcpy(key->z, seed + ML_KEM_RANDOM_BYTES, ML_KEM_RANDOM_BYTES);' \
    'memcpy(key->z, seed + ML_KEM_RANDOM_BYTES - 1, ML_KEM_RANDOM_BYTES);'

# K-PKE glue (a1_kpke_assumed_glue.saw): the C and its mirror change the
# same way, so the C-to-mirror proofs pass and the named glue step fails.
KG=a1_kpke_assumed_glue.saw
add dec-v-shift+model $KG decrypt_cpa \
    'scalar_decode(&v, ctext + vinfo->u_vector_bytes, dv);' \
    'scalar_decode(&v, ctext + vinfo->u_vector_bytes - 32, dv);'
add_model dec-v-shift+model a1_KPKE.cry \
    'decM s c = encM1 (subPoly (dcmp5v (drop`{1408} c)) (invNtt (innerM s (decU (take`{1408} c)))))' \
    'decM s c = encM1 (subPoly (dcmp5v (take`{160} (drop`{1376} c))) (invNtt (innerM s (decU (take`{1408} c)))))' \
    'decrypt glue'
add enc-e2+model $KG encrypt_cpa \
    'input[ML_KEM_RANDOM_BYTES] = counter;' \
    'input[ML_KEM_RANDOM_BYTES] = counter + 1;'
add_model enc-e2+model a1_KPKE.cry \
    'encE2Nonce = 8' \
    'encE2Nonce = 9' \
    'encrypt glue'
add tadd-stride+model $KG matrix_mult_transpose_add_generic \
    'scalar_mult_add(out, (mr += rank), ++ar);' \
    'scalar_mult_add(out, (mr += rank - 1), ++ar);'
add_model tadd-stride+model a1_KPKE.cry \
    '[ foldl (\acc j -> multAddM acc (mm @ (4 * j + i)) (s @ j)) (t0 @ i) [0 .. 3 : [8]]' \
    '[ foldl (\acc j -> multAddM acc (mm @ (3 * j + i)) (s @ j)) (t0 @ i) [0 .. 3 : [8]]' \
    'keygen glue'

names=("$@")
[ ${#names[@]} -eq 0 ] && names=(ntt-swap-zetas ntt-drop-add-q invntt-skip-last-layer invntt-wrong-scale
    reduce-short-shift reduce-once-wrong-bit encode-carry encode1-bit-order decode-partial-mask
    decode12-nibble compress-rounding decompress-rounding
    mult-hi-operand multadd-drop-acc inner-rhs-stuck mult-hi-plus1+model
    prf-ret cbd-bit gencbd-nonce expand-ij
    sub-swap vddn-stride dec-v-offset gencbdntt-nonce add-operand vadd-rhs vcmp-first venc-first
    ddadd-half mulintt-ar enc-e2-nonce hashg-ret hashh-ret tadd-row genkey-z
    dec-v-shift+model enc-e2+model tadd-stride+model)
for n in "${names[@]}"; do
    [ -n "${FILE[$n]:-}" ] || { echo "unknown mutant: $n"; exit 1; }
done

# One mutant, in its own directory build/mut/<name>/; writes the verdict
# to build/mut/<name>.result.
run_one() {
    local n=$1 D="$MUT/$1"
    rm -rf "$D"; mkdir -p "$D"
    python3 -I - "$OPENSSL/crypto/ml_kem/ml_kem.c" "$D/ml_kem.c" "${OLD[$n]}" "${NEW[$n]}" <<'EOF'
import sys
src, dst, old, new = sys.argv[1:]
text = open(src).read()
assert text.count(old) == 1, f"mutation site not unique: {old!r}"
open(dst, "w").write(text.replace(old, new))
EOF
    (cd "$OPENSSL" && clang -std=c11 -O1 -fno-inline -g -emit-llvm -c \
        -I include -I . -I crypto/ml_kem "$D/ml_kem.c" -o "$D/ml_kem.bc")
    # Point the proof file at the mutant's bitcode. The files written before
    # the sampling and K-PKE layers drop their includes (a1_ntt.saw:
    # a1_ntt_math.saw); the newer files keep theirs, as absolute paths.
    # For the inverse NTT, z3 with reduce uninterpreted runs for hours before
    # it finds a model; bitwuzla on the interpreted goal returns a concrete
    # counterexample in minutes.
    local model=0; [ -n "${MFILE[$n]:-}" ] && model=1
    python3 -I - "$HERE/${FILE[$n]}" "$D/a1_mut.saw" "$HERE" "$model" <<'EOF'
import sys, re
src, dst, here, model = sys.argv[1:]
text = open(src).read().replace('"build/ml_kem.bc"', '"' + dst.rsplit("/", 1)[0] + '/ml_kem.bc"')
text = text.replace('(w4_unint_z3 (concat arith ["scalarMultConst"]))', '(w4_unint_bitwuzla [])')
# a1_mult.saw: z3 ran for minutes on the first mult mutant; bitwuzla is used.
text = text.replace('let c_solver fns = w4_unint_z3 fns;', 'let c_solver fns = w4_unint_bitwuzla fns;')
if src.rsplit("/", 1)[1].startswith(("a1_sample", "a1_kpke")):
    if model == "0":
        text = re.sub(r'^include "([^"/]+)";$', lambda mt: f'include "{here}/{mt.group(1)}";', text, flags=re.M)
else:
    text = re.sub(r'^include .*$', '', text, flags=re.M)
open(dst, "w").write(text)
EOF
    local fail_re='Subgoal failed|unsolved|Counterexample|Invalid'
    local log="$D.log" res="$D.result" rc=0
    if [ -n "${MFILE[$n]:-}" ]; then
        local MD="$D/model"
        mkdir -p "$MD"; cp "$HERE"/*.cry "$MD/"
        # the newer proof files include others; give them the edited models
        case "${FILE[$n]}" in a1_sample*|a1_kpke*) cp "$HERE"/*.saw "$MD/";; esac
        python3 -I - "$MD/${MFILE[$n]}" "${MOLD[$n]}" "${MNEW[$n]}" <<'EOF'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, f"model mutation site not unique: {old!r}"
open(path, "w").write(text.replace(old, new))
EOF
        mv "$D/a1_mut.saw" "$MD/a1_mut.saw"
        (cd "$MD" && CRYPTOLPATH="$MD:${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs" timeout "$MUT_TIMEOUT" saw a1_mut.saw > "$log" 2>&1) || rc=$?
        local last; last=$(grep '^step: ' "$log" | tail -1 || true)
        local line; line=$(grep -m1 -E 'Invalid|Proof failed|unsolved|Counterexample' "$log" | cut -c1-120 || true)
        if [ "$rc" = 124 ]; then
            echo "TIMEOUT | $n | at '$last' (see $log)" > "$res"
        elif grep -q 'Subgoal failed' "$log"; then
            echo "NOT CAUGHT AS INTENDED | $n | a C-to-mirror proof failed (see $log)" > "$res"
        elif [[ "$last" == "step: ${STEP[$n]}"* ]] && [ -n "$line" ]; then
            echo "CAUGHT | $n | $last | $line" > "$res"
        else
            echo "NOT CAUGHT | $n | last step '$last' (see $log)" > "$res"
        fi
    else
        (cd "$HERE" && timeout "$MUT_TIMEOUT" saw "$D/a1_mut.saw" > "$log" 2>&1) || rc=$?
        local last; last=$(grep '^step: ' "$log" | tail -1 || true)
        if [ "$rc" = 124 ]; then
            echo "TIMEOUT | $n | at '$last' (see $log)" > "$res"
        elif grep -q "Subgoal failed: ${FUNC[$n]} " "$log"; then
            local line; line=$(grep -m1 "Subgoal failed: ${FUNC[$n]} " "$log" | cut -c1-120)
            echo "CAUGHT | $n | ${FUNC[$n]} rejected${last:+ ($last)} | $line" > "$res"
        else
            echo "NOT CAUGHT | $n | no failed subgoal for ${FUNC[$n]} (see $log)" > "$res"
        fi
    fi
    rm -f "$D/ml_kem.c"
}
export -f run_one
export HERE ROOT OPENSSL MUT MUT_TIMEOUT
for v in FILE FUNC OLD NEW MFILE MOLD MNEW STEP; do export "${v}_DECL=$(declare -p $v)"; done

for n in "${names[@]}"; do rm -f "$MUT/$n.result"; done
printf '%s\n' "${names[@]}" | xargs -d '\n' -P "$JOBS" -I{} bash -c \
    'eval "$FILE_DECL"; eval "$FUNC_DECL"; eval "$OLD_DECL"; eval "$NEW_DECL"; eval "$MFILE_DECL";
     eval "$MOLD_DECL"; eval "$MNEW_DECL"; eval "$STEP_DECL"; run_one "$1"' _ {}

status=0
for n in "${names[@]}"; do
    r=$(cat "$MUT/$n.result" 2>/dev/null || echo "NOT CAUGHT | $n | no result (runner error)")
    echo "$r"
    case "$r" in CAUGHT*) ;; *) status=1;; esac
    # a catch must name a real failure line
    if [[ "$r" == CAUGHT* ]] && ! awk -F' [|] ' '{ exit !($4 ~ /Subgoal failed|unsolved|Counterexample|Invalid/) }' <<<"$r"; then
        echo "  (no failure line on the caught line above)"; status=1
    fi
done
exit $status
