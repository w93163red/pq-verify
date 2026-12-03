"""SLH-DSA (FIPS 205) reference CLI over fips205.py. Hex in, hex out.

  keygen  PARAM --sk-seed H --sk-prf H --pk-seed H        -> prints pk, sk
  sign    PARAM --sk H --msg H [--ctx H] [--ph HASHALG | --internal] [--addrnd H]
          prints the signature. No --addrnd means deterministic (addrnd = pk_seed).
  verify  PARAM --pk H --msg H --sig H [--ctx H] [--ph HASHALG | --internal]
          prints true or false, exit status 0 for true and 1 for false.
  list    prints the 12 parameter-set names and the sizes.

HASHALG is one of SHA2-224 SHA2-256 SHA2-384 SHA2-512 SHA2-512/224 SHA2-512/256
SHA3-224 SHA3-256 SHA3-384 SHA3-512 SHAKE-128 SHAKE-256.
--internal signs or verifies the raw message M' (Alg 19/20, no domain-separation prefix).
--ctx is empty by default; a context longer than 255 bytes prints "error: ctx too long" and exits 2.
"""
import argparse
import os
import sys

sys.dont_write_bytecode = True  # keep the skill directory read-only
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python -I drops the script dir
from fips205 import SLH_DSA, SLH_DSA_PARAM as PARAMS  # noqa: E402


def hx(s):
    return bytes.fromhex(s or '')


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=['keygen', 'sign', 'verify', 'list'])
    ap.add_argument('param', nargs='?')
    for a in ('sk-seed', 'sk-prf', 'pk-seed', 'sk', 'pk', 'msg', 'sig', 'ctx', 'addrnd', 'ph'):
        ap.add_argument('--' + a)
    ap.add_argument('--internal', action='store_true')
    a = ap.parse_args(argv)

    if a.cmd == 'list':
        for p in PARAMS:
            s = SLH_DSA(p)
            print(p, 'pk', s.pk_sz, 'sk', s.sk_sz, 'sig', s.sig_sz)
        return 0
    if a.param not in PARAMS:
        sys.exit(f'error: PARAM must be one of {list(PARAMS)}')
    s = SLH_DSA(a.param)

    if a.cmd == 'keygen':
        pk, sk = s.slh_keygen_internal(hx(a.sk_seed), hx(a.sk_prf), hx(a.pk_seed))
        print('pk', pk.hex().upper())
        print('sk', sk.hex().upper())
        return 0

    ctx, msg = hx(a.ctx), hx(a.msg)
    if len(ctx) > 255 and not a.internal:
        print('error: ctx too long')
        return 2
    if a.cmd == 'sign':
        addrnd = hx(a.addrnd) if a.addrnd is not None else None
        sk = hx(a.sk)
        if a.internal:
            sig = s.slh_sign_internal(msg, sk, addrnd)
        elif a.ph:
            sig = s.hash_slh_sign(msg, ctx, a.ph, sk, addrnd)
        else:
            sig = s.slh_sign(msg, ctx, sk, addrnd)
        if sig is None:
            print('error: unknown --ph')
            return 2
        print(sig.hex().upper())
        return 0

    pk, sig = hx(a.pk), hx(a.sig)
    if a.internal:
        ok = s.slh_verify_internal(msg, sig, pk)
    elif a.ph:
        ok = s.hash_slh_verify(msg, sig, ctx, a.ph, pk)
    else:
        ok = s.slh_verify(msg, sig, ctx, pk)
    print('true' if ok else 'false')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
