#!/usr/bin/env bash
# usage: proofs/examples/dilithium-mldsa/mutants.sh [mutant-name ...]   (default: all)
# "Able to fail" check, two kinds:
#   code    copy one ref/*.c file into build/mut/, apply one break, rebuild,
#           rerun a27_code.saw. Caught only if SAW first fails at the targeted
#           function's llvm_verify.
#   mirror  copy the .cry/.saw files into build/mutm/, break Model.cry (the
#           mirror that a27_code.saw ties to the C), rerun a27_lemmas.saw or a27_mont.saw.
#           Caught only if the first failing step is the targeted lemma. This
#           shows the mirror-to-FIPS-204 lemmas are not vacuous.
#   pack    break one poly.c packer, rerun a27_packing.saw; caught only if the
#           first failing step is that packer's llvm_verify.
#   unpack, unpack_keys, acc, hint
#           break one poly.c / polyvec.c / packing.c function, rebuild every
#           bitcode file in build/mut/<name>/, rerun a27_<kind>.saw; caught
#           only if the first failing step is that function's llvm_verify.
#   accm    break a27_acc.cry (the accumulation model the glue reasons about),
#           rerun a27_acc.saw; caught only at the targeted glue step.
#   sample  break poly.c / polyvec.c / symmetric-shake.c, rebuild the sampling
#           bitcode in build/mut/<name>/, rerun a27_sample.saw (or the case
#           driver for "uni case" / "eta case" steps, c1 = 128, 250); writes
#           build/mut/<name>/saw.pid. Caught only at the targeted step.
#   samplem break a27_sample.cry (the mirror the proofs state), same reruns.
#   hintm   break a27_hint.cry's HintBitUnpack restatement, rerun
#           a27_hint_agree.sh; caught only if the agreement check fails.
# Run run.sh first. JOBS (default 6) caps parallel SAW runs.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=${PQ_VERIFY_HOME:-$(cd "$HERE/../../.." && pwd)}
DILITHIUM="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/dilithium"
SAW_BIN="${SAW_BIN:-$(dirname "$(command -v cryptol || echo /cryptol-not-found/x)")}"
[ -x "$SAW_BIN/cryptol" ] || { echo "cryptol not found: put the SAW bin directory (saw, cryptol, solvers) on PATH or set SAW_BIN"; exit 1; }
export CVC5_REAL="$SAW_BIN/cvc5"
export PATH="$HERE/bin:$SAW_BIN:$PATH"
cd "$HERE"

# name | kind | file | expected failing step | old | new
declare -A KIND FILE STEP OLD NEW
add() { KIND[$1]=$2; FILE[$1]=$3; STEP[$1]=$4; OLD[$1]=$5; NEW[$1]=$6; }
add mont-shift code reduce.c montgomery_reduce \
    't = (a - (int64_t)t*Q) >> 32;' 't = (a - (int64_t)t*Q) >> 31;'
add reduce32-round code reduce.c reduce32 \
    't = (a + (1 << 22)) >> 23;' 't = (a + (1 << 21)) >> 23;'
add caddq-sign code reduce.c caddq \
    'a += (a >> 31) & Q;' 'a += (a >> 30) & Q;'
add freeze-skip-caddq code reduce.c freeze \
    $'a = reduce32(a);\n  a = caddq(a);' $'a = reduce32(a);'
add ntt-swap-zetas code ntt.c ntt \
    '0,    25847, -2608894,  -518909,' '0,    25847,  -518909, -2608894,'
add invntt-scale code ntt.c invntt_tomont \
    'const int32_t f = 41978;' 'const int32_t f = 41979;'
add power2round-round code rounding.c power2round \
    'a1 = (a + (1 << (D-1)) - 1) >> D;' 'a1 = (a + (1 << (D-1))) >> D;'
add decompose-mask code rounding.c decompose \
    'a1 &= 15;' 'a1 &= 7;'
add make_hint-edge code rounding.c make_hint \
    '(a0 == -GAMMA2 && a1 != 0)' '(a0 == -GAMMA2 && a1 == 0)'
add use_hint-wrap code rounding.c use_hint \
    $'if(a0 > 0)\n    return (a1 + 1) & 15;' $'if(a0 >= 0)\n    return (a1 + 1) & 15;'

add t1-pack-shift pack poly.c polyt1_pack \
    'r[5*i+1] = (a->coeffs[4*i+0] >> 8) | (a->coeffs[4*i+1] << 2);' 'r[5*i+1] = (a->coeffs[4*i+0] >> 8) | (a->coeffs[4*i+1] << 3);'
add w1-pack-shift pack poly.c polyw1_pack \
    'r[i] = a->coeffs[2*i+0] | (a->coeffs[2*i+1] << 4);' 'r[i] = a->coeffs[2*i+0] | (a->coeffs[2*i+1] << 3);'
add eta-pack-shift pack poly.c polyeta_pack \
    'r[3*i+0]  = (t[0] >> 0) | (t[1] << 3) | (t[2] << 6);' 'r[3*i+0]  = (t[0] >> 0) | (t[1] << 3) | (t[2] << 5);'
add t0-pack-shift pack poly.c polyt0_pack \
    'r[13*i+ 1] |=  t[1] <<  5;' 'r[13*i+ 1] |=  t[1] <<  4;'
add z-pack-shift pack poly.c polyz_pack \
    'r[5*i+2] |= t[1] << 4;' 'r[5*i+2] |= t[1] << 3;'

add unpack-t1-shift unpack poly.c polyt1_unpack \
    'r->coeffs[4*i+2] = ((a[5*i+2] >> 4) | ((uint32_t)a[5*i+3] << 4)) & 0x3FF;' 'r->coeffs[4*i+2] = ((a[5*i+2] >> 4) | ((uint32_t)a[5*i+3] << 5)) & 0x3FF;'
add unpack-eta-shift unpack poly.c polyeta_unpack \
    'r->coeffs[8*i+5] = ((a[3*i+1] >> 7) | (a[3*i+2] << 1)) & 7;' 'r->coeffs[8*i+5] = ((a[3*i+1] >> 7) | (a[3*i+2] << 2)) & 7;'
add unpack-t0-shift unpack poly.c polyt0_unpack \
    'r->coeffs[8*i+4] |= (uint32_t)a[13*i+8] << 12;' 'r->coeffs[8*i+4] |= (uint32_t)a[13*i+8] << 11;'
add unpack-z-shift unpack poly.c polyz_unpack \
    'r->coeffs[2*i+1] |= (uint32_t)a[5*i+4] << 12;' 'r->coeffs[2*i+1] |= (uint32_t)a[5*i+4] << 11;'
add pw-operand acc poly.c poly_pointwise_montgomery \
    'montgomery_reduce((int64_t)a->coeffs[i] * b->coeffs[i]);' 'montgomery_reduce((int64_t)a->coeffs[i] * a->coeffs[i]);'
add add-sub acc poly.c "poly_add w == a" \
    'c->coeffs[i] = a->coeffs[i] + b->coeffs[i];' 'c->coeffs[i] = a->coeffs[i] - b->coeffs[i];'
add acc-index acc polyvec.c polyvecl_pointwise_acc_montgomery \
    'poly_pointwise_montgomery(&t, &u->vec[i], &v->vec[i]);' 'poly_pointwise_montgomery(&t, &u->vec[i], &v->vec[i-1]);'
add hint-pack-val hint packing.c "pack_sig case 1" \
    '        sig[k++] = j;' '        sig[k++] = j + 1;'
add hint-pack-count hint packing.c "pack_sig case 0" \
    '    sig[OMEGA + i] = k;' '    sig[OMEGA + i] = k + 1;'
add pk-order unpack_keys packing.c pack_pk \
    'polyt1_pack(pk + i*POLYT1_PACKEDBYTES, &t1->vec[i]);' 'polyt1_pack(pk + i*POLYT1_PACKEDBYTES, &t1->vec[K-1-i]);'
add unpk-order unpack_keys packing.c unpack_pk \
    'polyt1_unpack(&t1->vec[i], pk + i*POLYT1_PACKEDBYTES);' 'polyt1_unpack(&t1->vec[i], pk + (K-1-i)*POLYT1_PACKEDBYTES);'
add sk-field unpack_keys packing.c pack_sk \
    '    sk[i] = key[i];' '    sk[i] = tr[i];'
add unsk-field unpack_keys packing.c unpack_sk \
    '    key[i] = sk[i];' '    key[i] = sk[i+1];'
add m-acc-partial accm a27_acc.cry "acc step 1" \
    'ps = [ms @ 0] # [s + m | s <- ps | m <- drop`{1} ms]' 'ps = [ms @ 0] # [s - m | s <- ps | m <- drop`{1} ms]'
add m-hint-order hintm a27_hint.cry "hint agreement" \
    '| (ix > first) /\ (y @ (ix - 1) >= y @ ix) then (False, h'"'"', ix)' '| (ix > first) /\ (y @ (ix - 1) > y @ ix) then (False, h'"'"', ix)'

# sample: break poly.c / polyvec.c / symmetric-shake.c (or, for m-*, a27_sample.cry),
# rebuild build/a27s/sample.bc in the mutant dir, rerun a27_sample.saw or, for
# a "uni case" / "eta case" step, the case driver on c1 = 128, 250 (at c1 = 0
# the first call's override also matches a second call with len 256, and a
# stale-buffer mutant then loops forever).
add stream-nonce-shift sample symmetric-shake.c stream128_init \
    $'t[1] = nonce >> 8;\n\n  shake128_init(state);' $'t[1] = nonce >> 7;\n\n  shake128_init(state);'
add stream-absorb-order sample symmetric-shake.c stream256_init \
    $'shake256_absorb(state, seed, CRHBYTES);\n  shake256_absorb(state, t, 2);' $'shake256_absorb(state, t, 2);\n  shake256_absorb(state, seed, CRHBYTES);'
add rej-uniform-mask sample poly.c "rej_uniform buflen 96" \
    't &= 0x7FFFFF;' 't &= 0xFFFFFF;'
add rej-eta-mod sample poly.c "rej_eta buflen 16" \
    't0 = t0 - (205*t0 >> 10)*5;' 't0 = t0 - (205*t0 >> 11)*5;'
add gamma1-offset sample poly.c poly_uniform_gamma1 \
    $'  polyz_unpack(a, buf);\n}' $'  polyz_unpack(a, buf + 1);\n}'
add challenge-swap sample poly.c "poly_challenge tests" \
    'c->coeffs[i] = c->coeffs[b];' 'c->coeffs[i] = c->coeffs[i];'
add challenge-sign sample poly.c "poly_challenge tests" \
    'c->coeffs[b] = 1 - 2*(signs & 1);' 'c->coeffs[b] = 1 - 2*((signs >> 1) & 1);'
add expand-nonce sample polyvec.c polyvec_matrix_expand \
    'poly_uniform(&mat[i].vec[j], rho, (i << 8) + j);' 'poly_uniform(&mat[i].vec[j], rho, (j << 8) + i);'
add gamma1-nonce sample polyvec.c polyvecl_uniform_gamma1 \
    'poly_uniform_gamma1(&v->vec[i], seed, L*nonce + i);' 'poly_uniform_gamma1(&v->vec[i], seed, L*nonce + i + 1);'
add eta-nonce sample polyvec.c polyveck_uniform_eta \
    $'for(i = 0; i < K; ++i)\n    poly_uniform_eta(&v->vec[i], seed, nonce++);' $'for(i = 0; i < K; ++i)\n    poly_uniform_eta(&v->vec[i], seed, ++nonce);'
add uni-stale-block sample poly.c "uni case 128" \
    '    stream128_squeezeblocks(buf + off, 1, &state);' ''
add eta-stale-block sample poly.c "eta case 128" \
    $'    stream256_squeezeblocks(buf, 1, &state);\n    ctr += rej_eta' '    ctr += rej_eta'
add m-uni-entry samplem a27_sample.cry "uni case 128" \
    'uniEntryAt c1 blks = [ if k < c1 then o1 @ k else o2 @ (k - c1) | k <- [0 .. 255] ]' 'uniEntryAt c1 blks = [ if k <= c1 then o1 @ k else o2 @ (k - c1) | k <- [0 .. 255] ]'
add m-chal-sign samplem a27_sample.cry "poly_challenge tests" \
    'chalSwap (c, signs) (i, b) = (put (put c i (c @ b)) (zext b) (drop (1 - 2 * (signs && 1))), signs >> 1)' 'chalSwap (c, signs) (i, b) = (put (put c i (c @ b)) (zext b) (drop (2 * (signs && 1) - 1)), signs >> 1)'

add m-mont-qinv mirror a27_mont.saw "mont exact" \
    'QINV = 58728449' 'QINV = 58728450'
add m-reduce32 mirror a27_lemmas.saw reduce32 \
    'where t = (a + (1 << 22)) >>$ 23' 'where t = (a + (1 << 22)) >>$ 22'
add m-caddq mirror a27_lemmas.saw caddq \
    'caddq a = a + ((a >>$ 31) && 8380417)' 'caddq a = a + ((a >>$ 31) && 8380416)'
add m-zetas mirror a27_lemmas.saw constants \
    '0,    25847, -2608894,  -518909,' '0,    25847,  -518909, -2608894,'
add m-ntt-butterfly mirror a27_lemmas.saw "ntt pass" \
    'cell i = if nttTop l i then a @ j + t else a @ j - t' 'cell i = if nttTop l i then a @ j + t else t - a @ j'
add m-invntt-scale mirror a27_lemmas.saw "invntt scale" \
    'invScale a = map (\x -> mont (41978 * sext x)) a' 'invScale a = map (\x -> mont (41979 * sext x)) a'
add m-power2round mirror a27_lemmas.saw power2round \
    'where a1 = (a + (1 << 12) - 1) >>$ 13' 'where a1 = (a + (1 << 12)) >>$ 13'
add m-decompose mirror a27_lemmas.saw decompose \
    'a0 - ((((8380417 - 1) / 2) - a0) >>$ 31 && 8380417)' 'a0'
add m-make_hint mirror a27_lemmas.saw make_hint \
    '(a0 == (-261888) /\ a1 != 0)' '(a0 == (-261888) /\ a1 == 0)'
add m-use_hint mirror a27_lemmas.saw use_hint \
    '| a0 >$ 0 then (a1 + 1) && 15' '| a0 >=$ 0 then (a1 + 1) && 15'

names=("$@")
[ ${#names[@]} -eq 0 ] && names=(mont-shift reduce32-round caddq-sign freeze-skip-caddq ntt-swap-zetas
    invntt-scale power2round-round decompose-mask make_hint-edge use_hint-wrap
    t1-pack-shift w1-pack-shift eta-pack-shift t0-pack-shift z-pack-shift
    m-mont-qinv m-reduce32 m-caddq m-zetas m-ntt-butterfly m-invntt-scale m-power2round
    m-decompose m-make_hint m-use_hint
    unpack-t1-shift unpack-eta-shift unpack-t0-shift unpack-z-shift
    pw-operand add-sub acc-index m-acc-partial m-hint-order
    pk-order unpk-order sk-field unsk-field
    hint-pack-val hint-pack-count
    stream-nonce-shift stream-absorb-order rej-uniform-mask rej-eta-mod gamma1-offset
    challenge-swap challenge-sign expand-nonce gamma1-nonce eta-nonce
    uni-stale-block eta-stale-block m-uni-entry m-chal-sign)

edit() {  # src dst old new
    python3 -I - "$@" <<'EOF'
import sys
src, dst, old, new = sys.argv[1:]
text = open(src).read()
assert text.count(old) == 1, f"mutation site not unique in {src}: {old!r}"
open(dst, "w").write(text.replace(old, new))
EOF
}

run_mutant() {
    local n=$1 dir log
    if [ "${KIND[$n]}" = code ]; then
        dir="$HERE/build/mut/$n"; rm -rf "$dir"; mkdir -p "$dir"
        edit "$DILITHIUM/ref/${FILE[$n]}" "$dir/${FILE[$n]}" "${OLD[$n]}" "${NEW[$n]}"
        local bcs=()
        for f in reduce ntt rounding; do
            local src="$DILITHIUM/ref/$f.c"; [ "$f.c" = "${FILE[$n]}" ] && src="$dir/$f.c"
            clang -std=c99 -O0 -fwrapv -g -emit-llvm -c -DDILITHIUM_MODE=5 -I "$DILITHIUM/ref" "$src" -o "$dir/$f.bc"
            bcs+=("$dir/$f.bc")
        done
        llvm-link-21 "${bcs[@]}" -o "$dir/dilithium.bc"
        sed "s|\"build/dilithium.bc\"|\"$dir/dilithium.bc\"|" a27_code.saw > "$dir/a27_code.saw"
        if [ "${STEP[$n]}" = ntt ] || [ "${STEP[$n]}" = invntt_tomont ]; then
            # The symbolic counterexample search for a broken ntt does not
            # finish (z3 ends in a what4 "Parse exception" after 200-2300 s,
            # yices runs past 10 min), so these mutants run the same
            # llvm_verify step on one fixed input vector.
            sed -i 's/    a <- llvm_fresh_var "a" (llvm_array 256 (llvm_int 32));/    let a = {{ [ drop ((i * 32749) % 16760833) - 8380416 | (i : [64]) <- [0 .. 255] ] : [256][32] }};/' "$dir/a27_code.saw"
            grep -q 'let a = {{' "$dir/a27_code.saw"
        fi
        log="$dir/saw.log"
        (export CRYPTOLPATH="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs:$ROOT/acvp/mldsa-cryptol/extra:$HERE"
         saw "$dir/a27_code.saw" > "$log" 2>&1) && rc=0 || rc=$?
        last=$(grep -o 'Proof succeeded! pqcrystals_dilithium5_ref_[a-z0-9_]*' "$log" | tail -1 | sed 's/.*_ref_//')
        failed=$(grep -o '^Verifying pqcrystals_dilithium5_ref_[a-z0-9_]*' "$log" | tail -1 | sed 's/.*_ref_//')
    elif [ "${KIND[$n]}" = pack ]; then
        dir="$HERE/build/mut/$n"; rm -rf "$dir"; mkdir -p "$dir/build"
        edit "$DILITHIUM/ref/poly.c" "$dir/poly.c" "${OLD[$n]}" "${NEW[$n]}"
        clang -std=c99 -O0 -fwrapv -g -emit-llvm -c -DDILITHIUM_MODE=5 -I "$DILITHIUM/ref" "$dir/poly.c" -o "$dir/build/poly.bc"
        cp a27_packing.saw Packing.cry "$dir/"
        log="$dir/saw.log"
        (cd "$dir"; export CRYPTOLPATH="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs:$ROOT/acvp/mldsa-cryptol/extra:$dir"
         saw a27_packing.saw > "$log" 2>&1) && rc=0 || rc=$?
        last=$(grep '^== ' "$log" | head -n -1 | tail -1 | sed 's/^== //')
        failed=$(grep '^== ' "$log" | tail -1 | sed 's/^== //')
    elif [ "${KIND[$n]}" = unpack ] || [ "${KIND[$n]}" = unpack_keys ] || [ "${KIND[$n]}" = acc ] || [ "${KIND[$n]}" = hint ] || [ "${KIND[$n]}" = accm ]; then
        dir="$HERE/build/mut/$n"; rm -rf "$dir"; mkdir -p "$dir/build/a27h"
        cp ./*.cry a27_mont.saw a27_unpack.saw a27_unpack_keys.saw a27_acc.saw a27_hint.saw "$dir/"
        local cdir="$dir/c"; mkdir -p "$cdir"
        if [ "${KIND[$n]}" = accm ]; then
            edit "$HERE/${FILE[$n]}" "$dir/${FILE[$n]}" "${OLD[$n]}" "${NEW[$n]}"
        else
            edit "$DILITHIUM/ref/${FILE[$n]}" "$cdir/${FILE[$n]}" "${OLD[$n]}" "${NEW[$n]}"
        fi
        for f in poly packing polyvec reduce; do
            local src="$DILITHIUM/ref/$f.c"; [ -f "$cdir/$f.c" ] && src="$cdir/$f.c"
            clang -std=c99 -O0 -fwrapv -g -emit-llvm -c -DDILITHIUM_MODE=5 -I "$DILITHIUM/ref" "$src" -o "$dir/build/a27h/$f.bc"
        done
        cp "$dir/build/a27h/poly.bc" "$dir/build/poly.bc"
        llvm-link-21 "$dir/build/a27h/poly.bc" "$dir/build/a27h/packing.bc" -o "$dir/build/a27h/hint.bc"
        llvm-link-21 "$dir/build/a27h/poly.bc" "$dir/build/a27h/polyvec.bc" "$dir/build/a27h/reduce.bc" -o "$dir/build/a27h/acc.bc"
        local script=a27_${KIND[$n]%m}.saw
        if [ "${KIND[$n]}" = acc ]; then
            # z3 needs 45+ min to refute a broken pointwise product; bitwuzla is the
            # mutant solver. A swap that matches nothing is a setup error.
            sed -i 's/^let code_solver fns = w4_unint_z3 fns;$/let code_solver fns = w4_unint_bitwuzla fns;/' "$dir/a27_acc.saw"
            grep -q '^let code_solver fns = w4_unint_bitwuzla fns;$' "$dir/a27_acc.saw" || { echo "SETUP ERROR $n: solver swap did not match"; return 1; }
        fi
        log="$dir/saw.log"
        (cd "$dir"; export CRYPTOLPATH="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs:$ROOT/acvp/mldsa-cryptol/extra:$dir"
         saw +RTS -M8G -RTS "$script" > "$log" 2>&1) && rc=0 || rc=$?
        last=$(grep '^== ' "$log" | head -n -1 | tail -1 | sed 's/^== //')
        failed=$(grep '^== ' "$log" | tail -1 | sed 's/^== //')
    elif [ "${KIND[$n]}" = sample ] || [ "${KIND[$n]}" = samplem ]; then
        dir="$HERE/build/mut/$n"; rm -rf "$dir"; mkdir -p "$dir/build/a27s" "$dir/c"
        cp ./*.cry a27_sample.saw a27_sample_setup.saw a27_sample_cases.saw "$dir/"
        if [ "${KIND[$n]}" = samplem ]; then
            edit "$HERE/${FILE[$n]}" "$dir/${FILE[$n]}" "${OLD[$n]}" "${NEW[$n]}"
        else
            edit "$DILITHIUM/ref/${FILE[$n]}" "$dir/c/${FILE[$n]}" "${OLD[$n]}" "${NEW[$n]}"
        fi
        local sbcs=()
        for f in poly polyvec symmetric-shake reduce ntt rounding; do
            local src="$DILITHIUM/ref/$f.c"; [ -f "$dir/c/$f.c" ] && src="$dir/c/$f.c"
            clang -std=c99 -O0 -fwrapv -g -emit-llvm -c -DDILITHIUM_MODE=5 -I "$DILITHIUM/ref" "$src" -o "$dir/build/a27s/$f.bc"
            sbcs+=("$dir/build/a27s/$f.bc")
        done
        llvm-link-21 "${sbcs[@]}" -o "$dir/build/a27s/sample.bc"
        # z3 can take many minutes to refute; bitwuzla is the mutant solver for
        # the glue and challenge steps. A swap that matches nothing is a setup error.
        sed -i 's/^let glue_solver fns = w4_unint_z3 fns;$/let glue_solver fns = w4_unint_bitwuzla fns;/; s/^let chal_solver fns = w4_unint_z3 fns;$/let chal_solver fns = w4_unint_bitwuzla fns;/' "$dir/a27_sample.saw"
        [ "$(grep -c '^let \(glue\|chal\)_solver fns = w4_unint_bitwuzla fns;$' "$dir/a27_sample.saw")" = 2 ] || { echo "SETUP ERROR $n: solver swap did not match"; return 1; }
        local script=a27_sample.saw
        case "${STEP[$n]}" in
            "uni case"*|"eta case"*)
                printf 'let case_uni = %s;\nlet case_list = [128, 250];\ninclude "../../a27_sample_cases.saw";\n' \
                    "$([ "${STEP[$n]#uni}" != "${STEP[$n]}" ] && echo true || echo false)" > "$dir/build/a27s/mcases.saw"
                script=build/a27s/mcases.saw;;
        esac
        log="$dir/saw.log"
        (cd "$dir/$(dirname "$script")"; export CRYPTOLPATH="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs:$ROOT/acvp/mldsa-cryptol/extra:$dir"
         timeout 3600 saw +RTS -M8G -RTS "$(basename "$script")" > "$log" 2>&1 & echo $! > "$dir/saw.pid"; wait $!) && rc=0 || rc=$?
        [ $rc -eq 124 ] && { echo "TIMEOUT $n at '${STEP[$n]}'"; return 1; }
        last=$(grep '^== ' "$log" | head -n -1 | tail -1 | sed 's/^== //')
        failed=$(grep '^== ' "$log" | tail -1 | sed 's/^== //')
    elif [ "${KIND[$n]}" = hintm ]; then
        dir="$HERE/build/mutm/$n"; rm -rf "$dir"; mkdir -p "$dir"
        cp ./*.cry a27_hint_agree.sh "$dir/"
        edit a27_hint.cry "$dir/a27_hint.cry" "${OLD[$n]}" "${NEW[$n]}"
        log="$dir/saw.log"
        (export CRYPTOLPATH="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs:$ROOT/acvp/mldsa-cryptol/extra:$dir"
         bash "$dir/a27_hint_agree.sh" > "$log" 2>&1) && rc=0 || rc=$?
        last=""
        failed=$(grep -q '^hint agreement FAILED' "$log" && echo "hint agreement" || true)
    else
        dir="$HERE/build/mutm/$n"; rm -rf "$dir"; mkdir -p "$dir"
        cp Layered.cry Lemmas.cry Rounding.cry a27_lemmas.saw a27_mont.saw "$dir/"
        edit Model.cry "$dir/Model.cry" "${OLD[$n]}" "${NEW[$n]}"
        log="$dir/saw.log"
        (cd "$dir"; export CRYPTOLPATH="${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/cryptol-specs:$ROOT/acvp/mldsa-cryptol/extra:$dir"
         saw "${FILE[$n]}" > "$log" 2>&1) && rc=0 || rc=$?
        last=$(grep '^== ' "$log" | head -n -1 | tail -1 | sed 's/^== //')
        failed=$(grep '^== ' "$log" | tail -1 | sed 's/^== //')
    fi
    # A real refutation names a failed subgoal or prints a counterexample; a
    # load, type or solver-protocol error does not count.
    first=$(grep -m1 -E 'Subgoal failed|Proof failed|Invalid: \[|[Cc]ounterexample' "$log" | cut -c1-160 || true)
    # A call out of order against the ghost XOF model fails a literal ghost
    # precondition; that is a refutation too (composition.md).
    if [ -z "$first" ] && { [ "${KIND[$n]}" = sample ] || [ "${KIND[$n]}" = samplem ]; }; then
        first=$(grep -m1 -A6 'No override specification applies' "$log" | grep -m1 'preconditions that failed concretely' | cut -c1-160 || true)
        [ -n "$first" ] && first="No override specification applies (${first# })"
    fi
    # hintNegControl is refuted on every run, so hintm needs the failing check itself.
    if [ "${KIND[$n]}" = hintm ]; then
        first=$(grep -m1 -E '^(hintAgrees[A-Za-z]*|hintUnpackAgrees|validAccepted|hintCraftedOk)( .*)? = False' "$log" | cut -c1-160 || true)
    fi
    if [ $rc -eq 0 ]; then
        echo "NOT CAUGHT $n: proofs still pass"; return 1
    elif [ -z "$first" ]; then
        echo "NO REFUTATION $n: SAW stopped at '$failed' without a counterexample: $(grep -m1 -i 'error\|exception' "$log" | cut -c1-160)"; return 1
    elif [ "$failed" = "${STEP[$n]}" ]; then
        echo "CAUGHT $n at '${STEP[$n]}' (last pass: '$last'; first failure: $first)"
    else
        echo "CAUGHT ELSEWHERE $n: wanted '${STEP[$n]}', failed at '$failed' ($first)"; return 1
    fi
}

JOBS="${JOBS:-6}"
status=0
for n in "${names[@]}"; do
    while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n || true; done
    ( run_mutant "$n" > "$HERE/build/mutant-$n.out" 2>&1 || exit 1 ) &
done
for j in $(jobs -rp); do wait "$j" || status=1; done
for n in "${names[@]}"; do cat "$HERE/build/mutant-$n.out"; grep -q "^CAUGHT [^ ]* at '" "$HERE/build/mutant-$n.out" || status=1; done
exit $status
