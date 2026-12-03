"""Cross-checks xmss.py against XMSS/xmss-reference on random inputs.

usage: python3 -I xcheck_xmssref.py XMSSREF_CLI [--workers N] [--seed N] [--max-tree-h 10] [--only NAME ...]

For every parameter set whose per-layer tree height h/d is at most --max-tree-h:
  keygen    same (S_XMSS, SK_PRF, SEED) in, public keys equal byte for byte
  sign      same key and index, signatures equal byte for byte (index 0, 1, the last leaf of the
            first tree, the first leaf of the second tree, one random index). At the last index
            2^h - 1 only verification is checked: the reference verifier must accept the oracle's
            signature, and the oracle must accept its own
  verify    each verifier accepts the other's signature; both reject 8 mutated signatures
  rfc8391   a signature from the oracle's RFC 8391 key derivation is accepted by the reference
xmss-reference derives WOTS+ keys as SP 800-208 Alg 10' does, with one S_XMSS for every tree of
an XMSS^MT.
"""
import multiprocessing
import os
import random
import subprocess
import sys

sys.dont_write_bytecode = True  # keep the skill directory read-only
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the oracle module one level up
import xmss as X  # noqa: E402


class XmssRef:
    def __init__(self, exe):
        self.p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, line):
        self.p.stdin.write(line + '\n')
        self.p.stdin.flush()
        return self.p.stdout.readline().split()

    def keygen(self, P, seed3):
        return bytes.fromhex(self.ask(f'keygen {P.name} {seed3.hex()}')[1])

    def sign(self, P, seed3, idx, msg):
        return bytes.fromhex(self.ask(f'sign {P.name} {seed3.hex()} {idx} {msg.hex() or "-"}')[1])

    def verify(self, P, pk, msg, sig):
        return self.ask(f'verify {P.name} {pk.hex()} {msg.hex() or "-"} {sig.hex()}')[0] == '1'


def mutants(P, rng, sig):
    n, ib = P.n, P.idx_bytes
    out = [sig + b'\x00', sig[:-1]]
    if ib * 8 > P.h:
        out.append((2 ** P.h).to_bytes(ib, 'big') + sig[ib:])      # idx = 2^h
    for lo, hi in ((0, ib), (ib, ib + n), (ib + n, len(sig) - P.tree_h * n), (len(sig) - P.tree_h * n, len(sig))):
        i = rng.randrange(lo, hi)                                      # idx, r, a WOTS+ value, an auth node
        out.append(sig[:i] + bytes([sig[i] ^ (1 << rng.randrange(8))]) + sig[i + 1:])
    while len(out) < 8:
        i = rng.randrange(len(sig))
        out.append(sig[:i] + bytes([sig[i] ^ 0x80]) + sig[i + 1:])
    return out


def check_set(args):
    exe, name, seed = args
    P = X.PARAMS[name]
    rng = random.Random(f'{seed}/{name}')
    ref = XmssRef(exe)
    tally, log = {}, []

    def rec(check, ok, detail=''):
        t = tally.setdefault(check, [0, 0])
        t[0 if ok else 1] += 1
        if not ok:
            log.append(f'FAIL {name} {check} {detail}')

    S, SK_PRF, SEED = (rng.randbytes(P.n) for _ in range(3))
    seed3 = S + SK_PRF + SEED
    k = X.Key(P, S, SK_PRF, SEED)
    pk_o, pk_a = k.public_key(), ref.keygen(P, seed3)
    rec('keygen pk equal', pk_o == pk_a, f'oracle {pk_o.hex()} xmss-reference {pk_a.hex()}')
    th = P.tree_h
    idxs = sorted({0, 1, 2 ** th - 1, 2 ** P.h - 1, rng.randrange(2 ** P.h)} | ({2 ** th} if P.d > 1 else set()))
    for idx in idxs:
        msg = rng.randbytes(rng.choice([0, 1, 32, 100]))
        sig_o = k.sign(idx, msg)
        sig_a = ref.sign(P, seed3, idx, msg) if idx != 2 ** P.h - 1 else None
        rec('xmss-reference verifies oracle sig', ref.verify(P, pk_o, msg, sig_o), f'idx {idx}')
        rec('oracle verifies own sig', X.verify(P.family, pk_o, msg, sig_o), f'idx {idx}')
        if idx != 2 ** P.h - 1:
            rec('sign equal byte for byte', sig_o == sig_a, f'idx {idx}')
            rec('oracle verifies xmss-reference sig', X.verify(P.family, pk_a, msg, sig_a), f'idx {idx}')
        for m in mutants(P, rng, sig_o):
            va, vo = ref.verify(P, pk_o, msg, m), X.verify(P.family, pk_o, msg, m)
            rec('mutated sig: both reject', not va and not vo,
                f'idx {idx} xmss-reference {va} oracle {X.verify_reason(P.family, pk_o, msg, m)}')
        log.append(f'{name} idx {idx}: {"verify only" if sig_a is None else "equal" if sig_o == sig_a else "different"}')
    k2 = X.Key(P, S, SK_PRF, SEED, method='rfc8391')
    idx = rng.randrange(2 ** th)
    msg = rng.randbytes(40)
    pk2, sig2 = k2.public_key(), k2.sign(idx, msg)
    rec('rfc8391-keygen sig accepted by xmss-reference', ref.verify(P, pk2, msg, sig2) and X.verify(P.family, pk2, msg, sig2))
    rec('rfc8391-keygen pk differs from sp800-208 pk', pk2 != pk_o)
    return name, tally, log


def main():
    argv = sys.argv[1:]

    def opt(flag, default):
        return argv[argv.index(flag) + 1] if flag in argv else default

    exe = argv[0]
    seed = int(opt('--seed', 20261124))
    max_th = int(opt('--max-tree-h', 10))
    only = argv[argv.index('--only') + 1:] if '--only' in argv else None
    names = [p.name for p in X.PARAMS.values() if p.tree_h <= max_th and (only is None or p.name in only)]
    skipped = [p.name for p in X.PARAMS.values() if p.tree_h > max_th and (only is None or p.name in only)]
    # Biggest jobs first so the pool finishes evenly.
    names.sort(key=lambda nm: -(X.PARAMS[nm].d * 2 ** X.PARAMS[nm].tree_h * X.PARAMS[nm].len))
    fails = 0
    rows = []
    with multiprocessing.Pool(int(opt('--workers', 8))) as pool:
        for name, tally, log in pool.imap_unordered(check_set, [(exe, nm, seed) for nm in names]):
            for line in log:
                print(line, flush=True)
            for check, (p, f) in tally.items():
                rows.append((name, check, p, f))
                fails += f
    order = {p.name: i for i, p in enumerate(X.PARAMS.values())}
    print('== tally (parameter set | SP 800-208 approved | check | pass | fail)')
    for name, check, p, f in sorted(rows, key=lambda r: (order[r[0]], r[1])):
        print(f'{name} | {"yes" if X.PARAMS[name].approved else "no (RFC 8391 only)"} | {check} | {p} | {f}')
    for name in skipped:
        print(f'{name} | {"yes" if X.PARAMS[name].approved else "no (RFC 8391 only)"} | not run here (h/d = '
              f'{X.PARAMS[name].tree_h} > {max_th}) | 0 | 0')
    print(f'TOTAL pass {sum(r[2] for r in rows)} fail {fails} sets {len(names)} skipped {len(skipped)}')
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
