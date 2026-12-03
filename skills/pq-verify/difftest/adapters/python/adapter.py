"""Python adapter: answers difftest requests (HARNESS.md) with this repo's own oracles.

Copy this file to start an adapter for a Python library: keep main() and replace the body of
each branch in run() with a call into your library. Ops your library cannot express return
UNSUPPORTED. Here SLH-DSA, LMS, HSS and XMSS are answered; ML-KEM and ML-DSA are UNSUPPORTED
because this repo has no Python oracle for them (see the C adapter).
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.dont_write_bytecode = True  # keep the skill directory read-only
for d in ('slhdsa', 'lms', 'xmss'):
    sys.path.insert(0, os.path.join(ROOT, 'oracles', d))
from fips205 import SLH_DSA  # noqa: E402
import lms as L  # noqa: E402
import xmss as X  # noqa: E402

_slh = {}


def slh(param):
    if param not in _slh:
        _slh[param] = SLH_DSA(param)
    return _slh[param]


def run(op, param, a):
    h = {k: bytes.fromhex(v) for k, v in a.items() if k not in ('iface', 'ph')}
    internal, ph = a.get('iface') == 'internal', a.get('ph', '')
    if op == 'slhdsa.keygen':
        pk, sk = slh(param).slh_keygen_internal(h['sk_seed'], h['sk_prf'], h['pk_seed'])
        return (pk + sk).hex()
    if op == 'slhdsa.sign':
        s, addrnd = slh(param), h['addrnd'] or None
        if internal:
            sig = s.slh_sign_internal(h['msg'], h['sk'], addrnd)
        elif ph:
            sig = s.hash_slh_sign(h['msg'], h['ctx'], ph, h['sk'], addrnd)
        else:
            sig = s.slh_sign(h['msg'], h['ctx'], h['sk'], addrnd)
        return sig.hex() if sig is not None else 'REJECTED sign returned nothing'
    if op == 'slhdsa.verify':
        s = slh(param)
        if internal:
            ok = s.slh_verify_internal(h['msg'], h['sig'], h['pk'])
        elif ph:
            ok = s.hash_slh_verify(h['msg'], h['sig'], h['ctx'], ph, h['pk'])
        else:
            ok = s.slh_verify(h['msg'], h['sig'], h['ctx'], h['pk'])
        return '1' if ok else '0'
    if op == 'lms.keygen':
        lm, ot = param.split('/')
        return L.LmsKey(lm, ot, h['I'], h['seed']).public_key().hex()
    if op == 'lms.verify':
        return '1' if L.lms_verify(h['pk'], h['msg'], h['sig']) else '0'
    if op == 'hss.verify':
        return '1' if L.hss_verify(h['pk'], h['msg'], h['sig']) else '0'
    if op == 'xmss.verify':
        return '1' if X.verify(X.PARAMS[param].family, h['pk'], h['msg'], h['sig']) else '0'
    return f'UNSUPPORTED {op}'


def main():
    for raw in sys.stdin:
        op, param, args = raw.rstrip('\n').split('\t')
        a = dict(kv.split('=', 1) for kv in args.split(',') if kv)
        try:
            out = run(op, param, a)
        except Exception as e:  # the API's refusal is the answer: 0 for verify and check ops, REJECTED otherwise
            out = '0' if op.endswith(('.verify', 'check')) else f'REJECTED {type(e).__name__}: {e}'
        print(out, flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
