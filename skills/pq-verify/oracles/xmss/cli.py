"""XMSS / XMSS^MT reference CLI over xmss.py (RFC 8391 + SP 800-208). Hex in, hex out.

  keygen  NAME --s H --sk-prf H --seed H [--method sp800-208|rfc8391]   -> public key
  sign    NAME --s H --sk-prf H --seed H --idx N --msg H [--method ...]  -> signature
  verify  NAME --pk H --msg H --sig H         -> VALID or INVALID: <reason>; exit 0 / 1
  list                                         -> every parameter set, its OID and sizes

NAME is a parameter-set name such as XMSS-SHA2_10_256 or XMSSMT-SHAKE256_20/4_192; for verify only
its family (XMSS or XMSSMT) is used, and the parameters come from the OID in --pk.
--s is S_XMSS (SP 800-208 Alg 10', one value for every tree of an XMSS^MT) or the RFC 8391 seed S.
The default --method is sp800-208, which SP 800-208 Section 8.1 makes mandatory.
"""
import argparse
import os
import sys

sys.dont_write_bytecode = True  # keep the skill directory read-only
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python -I drops the script dir
import xmss as X  # noqa: E402


def hx(s):
    return bytes.fromhex(s or '')


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=['keygen', 'sign', 'verify', 'list'])
    ap.add_argument('name', nargs='?')
    for a in ('s', 'sk-prf', 'seed', 'idx', 'msg', 'pk', 'sig'):
        ap.add_argument('--' + a)
    ap.add_argument('--method', default='sp800-208', choices=['sp800-208', 'rfc8391'])
    a = ap.parse_args(argv)
    if a.cmd == 'list':
        for p in X.PARAMS.values():
            print(f'{p.name} family={p.family} oid=0x{p.oid:08X} n={p.n} h={p.h} d={p.d} len={p.len} '
                  f'pk={p.pk_bytes} sig={p.sig_bytes} approved={"yes" if p.approved else "no"}')
        return 0
    if a.name not in X.PARAMS:
        sys.exit(f'error: unknown parameter set {a.name!r} (see "list")')
    P = X.PARAMS[a.name]
    if a.cmd == 'verify':
        r = X.verify_reason(P.family, hx(a.pk), hx(a.msg), hx(a.sig))
        print('VALID' if r is None else f'INVALID: {r}')
        return 0 if r is None else 1
    k = X.Key(P, hx(a.s), hx(a.sk_prf), hx(a.seed), method=a.method)
    if a.cmd == 'keygen':
        print(k.public_key().hex())
    else:
        print(k.sign(int(a.idx, 0), hx(a.msg)).hex())
    return 0


if __name__ == '__main__':
    sys.exit(main())
