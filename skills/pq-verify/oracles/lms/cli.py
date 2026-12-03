"""LMS / HSS reference CLI over lms.py (RFC 8554 + SP 800-208). Hex in, hex out.

  lms-keygen  --lms T --ots T --I H --seed H                  -> LMS public key
  lms-sign    --lms T --ots T --I H --seed H --q N --C H --msg H -> LMS signature
  lms-verify  --pk H --msg H --sig H [--sp800-208]             -> VALID or INVALID: <step>
  hss-keygen  --level T:T:I:SEED [--level ...]                 -> HSS public key
  hss-sign    --level T:T:I:SEED:q:C [--level ...] --msg H     -> HSS signature
  hss-verify  --pk H --msg H --sig H [--sp800-208]             -> VALID or INVALID: <step>
  list                                                          -> every typecode and its parameters

T is a parameter-set name (LMS_SHA256_M32_H5, LMOTS_SHAKE_N24_W4, ...) or a typecode (5, 0x14).
Levels are given top (level 0) first. Each level's (I, SEED) is the Appendix A private key of
that LMS tree; q and C are the leaf index and randomizer that level signs with.
Keygen and sign refuse parameter pairs that SP 800-208 Section 4 forbids (mixed hash functions);
--allow-mixed lifts that. Verify follows RFC 8554 only, unless --sp800-208 is given.
Verify exits 0 for VALID and 1 for INVALID.
"""
import argparse
import os
import sys

sys.dont_write_bytecode = True  # keep the skill directory read-only
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python -I drops the script dir
import lms as L  # noqa: E402


def hx(s):
    return bytes.fromhex(s or '')


def ptype(s):
    try:
        return int(s, 0)
    except ValueError:
        return s


def key(lmst, otst, I, seed, strict):
    return L.LmsKey(ptype(lmst), ptype(otst), hx(I), hx(seed), sp800_208=strict)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=['lms-keygen', 'lms-sign', 'lms-verify', 'hss-keygen', 'hss-sign',
                                    'hss-verify', 'list'])
    for a in ('lms', 'ots', 'I', 'seed', 'q', 'C', 'msg', 'pk', 'sig'):
        ap.add_argument('--' + a)
    ap.add_argument('--level', action='append', default=[])
    ap.add_argument('--sp800-208', action='store_true')
    ap.add_argument('--allow-mixed', action='store_true')
    a = ap.parse_args(argv)
    strict = not a.allow_mixed

    if a.cmd == 'list':
        for o in L.OTS.values():
            print(f'0x{o.typecode:08X} {o.name} hash={o.hash} n={o.n} w={o.w} p={o.p} ls={o.ls}')
        for p in L.LMS.values():
            print(f'0x{p.typecode:08X} {p.name} hash={p.hash} m={p.m} h={p.h}')
        return 0
    if a.cmd == 'lms-keygen':
        print(key(a.lms, a.ots, a.I, a.seed, strict).public_key().hex())
        return 0
    if a.cmd == 'lms-sign':
        print(key(a.lms, a.ots, a.I, a.seed, strict).sign(int(a.q, 0), hx(a.C), hx(a.msg)).hex())
        return 0
    if a.cmd in ('hss-keygen', 'hss-sign'):
        levels, qs, Cs = [], [], []
        for spec in a.level:
            f = spec.split(':')
            levels.append(key(f[0], f[1], f[2], f[3], strict))
            if a.cmd == 'hss-sign':
                qs.append(int(f[4], 0))
                Cs.append(hx(f[5]))
        if a.cmd == 'hss-keygen':
            print(L.hss_public_key(levels, strict).hex())
        else:
            print(L.hss_sign(levels, qs, Cs, hx(a.msg), strict).hex())
        return 0
    fn = L.lms_verify_reason if a.cmd == 'lms-verify' else L.hss_verify_reason
    r = fn(hx(a.pk), hx(a.msg), hx(a.sig), a.sp800_208)
    print('VALID' if r is None else f'INVALID: {r}')
    return 0 if r is None else 1


if __name__ == '__main__':
    sys.exit(main())
