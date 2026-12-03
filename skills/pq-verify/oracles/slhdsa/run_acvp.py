"""Compare fips205.py against every NIST ACVP SLH-DSA case.

usage: python3 -I run_acvp.py OUT_FILE [--workers N] [--s-sigmax K] [--kinds keyGen,sigGen,sigVer]
Cases come from acvp/acvp_slh.py, reading the ACVP-Server checkout in $PQ_VERIFY_SOURCES
(default: ~/.cache/pq-verify/sources). --s-sigmax K keeps only the first K sigGen cases per group on the
slow 's' parameter sets (default: all). --kinds limits the test kinds (default: all three).
"""
import collections
import json
import multiprocessing as mp
import os
import subprocess
import sys
import time

sys.dont_write_bytecode = True  # keep the skill directory read-only
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python -I drops the script dir
from fips205 import SLH_DSA  # noqa: E402

_cache = {}


def scheme(p):
    if p not in _cache:
        _cache[p] = SLH_DSA(p)
    return _cache[p]


def hx(d, k):
    return bytes.fromhex(d[k]) if k in d else None


def check(d):
    """Return (ok, detail) for one case dict that carries 'kind'."""
    s = scheme(d['parameterSet'])
    kind = d['kind']
    if kind == 'keyGen':
        pk, sk = s.slh_keygen_internal(hx(d, 'skSeed'), hx(d, 'skPrf'), hx(d, 'pkSeed'))
        return pk.hex().upper() == d['pk'].upper() and sk.hex().upper() == d['sk'].upper(), 'keypair'
    ext = d['signatureInterface'] == 'external'
    ph = d['preHash'] == 'preHash' if ext else False
    msg, ctx = hx(d, 'message'), hx(d, 'context')
    if kind == 'sigGen':
        sk, addrnd = hx(d, 'sk'), hx(d, 'additionalRandomness')
        if not ext:
            sig = s.slh_sign_internal(msg, sk, addrnd)
        elif ph:
            sig = s.hash_slh_sign(msg, ctx, d['hashAlg'], sk, addrnd)
        else:
            sig = s.slh_sign(msg, ctx, sk, addrnd)
        return sig is not None and sig.hex().upper() == d['signature'].upper(), 'signature'
    pk, sig = hx(d, 'pk'), hx(d, 'signature')
    if not ext:
        r = s.slh_verify_internal(msg, sig, pk)
    elif ph:
        r = s.hash_slh_verify(msg, sig, ctx, d['hashAlg'], pk)
    else:
        r = s.slh_verify(msg, sig, ctx, pk)
    return bool(r) == d['testPassed'], f"verdict got {bool(r)} want {d['testPassed']}"


def work(d):
    t = time.time()
    try:
        ok, why = check(d)
    except Exception as e:
        ok, why = False, f'exception {e!r}'
    return d['kind'], d['parameterSet'], d.get('signatureInterface'), d.get('preHash'), \
        d.get('deterministic'), d['tgId'], d['tcId'], ok, why, time.time() - t


ROOT = os.environ.get('PQ_VERIFY_HOME') or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ACVP = os.path.join((os.environ.get('PQ_VERIFY_SOURCES') or os.path.join((os.environ.get('PQ_VERIFY_CACHE') or os.path.expanduser('~/.cache/pq-verify')), 'sources')), 'ACVP-Server')


def load(kind, s_sigmax):
    out = subprocess.run(['python3', '-I', os.path.join(ROOT, 'acvp', 'acvp_slh.py'), ACVP, kind],
                         check=True, capture_output=True, text=True).stdout
    cases, seen = [], collections.Counter()
    for line in out.splitlines():
        d = json.loads(line)
        d['kind'] = kind
        if kind == 'sigGen' and s_sigmax is not None and d['parameterSet'].endswith('s'):
            g = (d['parameterSet'], d['signatureInterface'], d.get('preHash'), d['deterministic'])
            seen[g] += 1
            if seen[g] > s_sigmax:
                continue
        cases.append(d)
    return cases


def main():
    out_file, *rest = sys.argv[1:]
    workers = int(rest[rest.index('--workers') + 1]) if '--workers' in rest else 8
    s_sigmax = int(rest[rest.index('--s-sigmax') + 1]) if '--s-sigmax' in rest else None
    workers = min(workers, 8)
    kinds = rest[rest.index('--kinds') + 1].split(',') if '--kinds' in rest else ['keyGen', 'sigGen', 'sigVer']
    cases = [c for k in kinds for c in load(k, s_sigmax)]
    cost = {'keyGen': 1, 'sigGen': 3, 'sigVer': 1}
    cases.sort(key=lambda c: (-(8 if c['parameterSet'].endswith('s') else 1) * cost[c['kind']]))
    t0 = time.time()
    groups = collections.defaultdict(lambda: [0, 0])
    fails, cpu = [], 0.0
    with mp.Pool(workers) as pool:
        for n, r in enumerate(pool.imap_unordered(work, cases, chunksize=1), 1):
            kind, ps, ifc, ph, det, tg, tc, ok, why, dt = r
            groups[(kind, ps, ifc, ph, det)][0 if ok else 1] += 1
            cpu += dt
            if not ok:
                fails.append((kind, ps, ifc, ph, det, tg, tc, why))
            if n % 100 == 0:
                print(f'{n}/{len(cases)} {time.time() - t0:.0f}s', file=sys.stderr, flush=True)
    wall = time.time() - t0
    tot_ok = sum(v[0] for v in groups.values())
    tot_bad = sum(v[1] for v in groups.values())
    with open(out_file, 'w') as f:
        mode = 'FULL' if s_sigmax is None else f"SUBSET: first {s_sigmax} sigGen cases per group on the 's' sets"
        f.write(f'mode {mode}\nworkers {workers}\nwall_seconds {wall:.0f}\ncpu_seconds {cpu:.0f}\n')
        f.write('kind\tparameterSet\tinterface\tpreHash\tdeterministic\tpass\tfail\n')
        for k in sorted(groups, key=str):
            f.write('\t'.join(str(x) for x in k) + f'\t{groups[k][0]}\t{groups[k][1]}\n')
        for kind in ('keyGen', 'sigGen', 'sigVer'):
            f.write(f'total {kind}\t{sum(v[0] for k, v in groups.items() if k[0] == kind)} pass\t'
                    f'{sum(v[1] for k, v in groups.items() if k[0] == kind)} fail\n')
        f.write(f'TOTAL\t{tot_ok} pass\t{tot_bad} fail\tof {len(cases)} cases\n')
        for x in fails:
            f.write('FAIL\t' + '\t'.join(str(y) for y in x) + '\n')
    print(open(out_file).read().split('kind\t')[0], f'TOTAL {tot_ok} pass {tot_bad} fail')
    return 1 if tot_bad else 0


if __name__ == '__main__':
    sys.exit(main())
