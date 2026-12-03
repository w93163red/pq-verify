"""Cross-checks lms.py against cisco/hash-sigs on random inputs.

usage: python3 -I xcheck_hashsigs.py HASHSIGS_CLI [--seed N]
hash-sigs supports only the RFC 8554 SHA-256 sets (LMS types 5-9, LM-OTS types 1-4).

hash-sigs derives everything below the top tree and every randomizer C from the top (SEED, I)
by its "ACVP Definition.txt" rule (Appendix A's hash with i = 65533 for C, 65534 for a child
SEED, 65535 for a child I). That rule is not in RFC 8554 or SP 800-208, so it lives here and
the oracle is called with explicit per-level (I, SEED, q, C).
"""
import os
import random
import subprocess
import sys

sys.dont_write_bytecode = True  # keep the skill directory read-only
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the oracle module one level up
import lms as L  # noqa: E402

LMS_SETS = [5, 6, 7, 8, 9]
OTS_SETS = [1, 2, 3, 4]


class HashSigs:
    def __init__(self, exe):
        self.p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, line):
        self.p.stdin.write(line + '\n')
        self.p.stdin.flush()
        return self.p.stdout.readline().split()

    def keygen(self, params, seed, I):
        r = self.ask(f'keygen {len(params)} ' + ' '.join(f'{a} {b}' for a, b in params) + f' {seed.hex()} {I.hex()}')
        return bytes.fromhex(r[1])

    def sign(self, params, seed, I, index, msg):
        r = self.ask(f'sign {len(params)} ' + ' '.join(f'{a} {b}' for a, b in params)
                     + f' {seed.hex()} {I.hex()} {index} {msg.hex() or "-"}')
        if r[0] != 'sig':
            raise RuntimeError(' '.join(r))
        return bytes.fromhex(r[1])

    def verify(self, pk, msg, sig):
        return self.ask(f'verify {pk.hex()} {msg.hex() or "-"} {sig.hex()}') == ['1']


def hashsigs_derive(lms, I, SEED, q, j):
    return lms.H(I + L.u32(q) + L.u16(j) + b'\xff' + SEED)


_trees = {}


def level_key(lmst, otst, I, SEED):
    k = (lmst, otst, I, SEED)
    if k not in _trees:
        _trees[k] = L.LmsKey(lmst, otst, I, SEED)
    return _trees[k]


def oracle_sign(params, seed, I, index, msg):
    """HSS signature at overall index `index` with hash-sigs's derivation of child keys and C."""
    hs = [L.LMS[a].h for a, _ in params]
    qs, rest = [], index
    for h in reversed(hs):
        qs.insert(0, rest % 2 ** h)
        rest //= 2 ** h
    assert rest == 0
    levels, Cs = [], []
    for i, (a, b) in enumerate(params):
        k = level_key(a, b, I, seed)
        levels.append(k)
        Cs.append(hashsigs_derive(k.lms, I, seed, qs[i], 0xFFFD))
        seed, I = hashsigs_derive(k.lms, I, seed, qs[i], 0xFFFE), hashsigs_derive(k.lms, I, seed, qs[i], 0xFFFF)[:16]
    return L.hss_sign(levels, qs, Cs, msg)


def mutants(rng, sig):
    out = [sig[:-1], sig + b'\x00', (int.from_bytes(sig[:4], 'big') ^ 1).to_bytes(4, 'big') + sig[4:]]
    for _ in range(6):
        i = rng.randrange(len(sig))
        out.append(sig[:i] + bytes([sig[i] ^ (1 << rng.randrange(8))]) + sig[i + 1:])
    if len(sig) > 12:
        q = int.from_bytes(sig[4:8], 'big')
        out.append(sig[:4] + (q + 2 ** 25).to_bytes(4, 'big') + sig[8:])  # q >= 2^h at level 0
    return out


def main():
    exe = sys.argv[1]
    rng = random.Random(int(sys.argv[sys.argv.index('--seed') + 1]) if '--seed' in sys.argv else 20261124)
    ref = HashSigs(exe)
    tally = {}
    fails = 0

    def rec(label, check, ok, detail=''):
        nonlocal fails
        t = tally.setdefault((label, check), [0, 0])
        t[0 if ok else 1] += 1
        if not ok:
            fails += 1
            print(f'FAIL {label} {check} {detail}', flush=True)

    configs = [[(a, b)] for a in (5, 6) for b in OTS_SETS]
    configs += [[(7, b)] for b in OTS_SETS]
    configs += [[(5, 4), (5, 3)], [(6, 3), (5, 1)], [(5, 2), (5, 4), (5, 1)], [(5, 4)] * 8]
    for params in configs:
        label = ' + '.join(f'{L.LMS[a].name}/{L.OTS[b].name}' for a, b in params)
        seed, I = rng.randbytes(32), rng.randbytes(16)
        pk_a = ref.keygen(params, seed, I)
        level0 = level_key(params[0][0], params[0][1], I, seed)
        pk_o = L.u32(len(params)) + level0.public_key()
        rec(label, 'keygen pk equal', pk_a == pk_o, f'hash-sigs {pk_a.hex()} oracle {pk_o.hex()}')
        total = 2 ** sum(L.LMS[a].h for a, _ in params)
        idxs = sorted({0, 1, total - 1, rng.randrange(total), rng.randrange(total)})
        for index in idxs:
            msg = rng.randbytes(rng.choice([0, 1, 33, 200]))
            sig_a = ref.sign(params, seed, I, index, msg)
            sig_o = oracle_sign(params, seed, I, index, msg)
            rec(label, 'sign equal byte for byte', sig_a == sig_o, f'index {index}')
            rec(label, 'oracle verifies hash-sigs sig', L.hss_verify(pk_a, msg, sig_a))
            rec(label, 'hash-sigs verifies oracle sig', ref.verify(pk_o, msg, sig_o))
            for m in mutants(rng, sig_o):
                va, vo = ref.verify(pk_o, msg, m), L.hss_verify(pk_o, msg, m)
                rec(label, 'mutated sig: verdicts equal (both reject)', va == vo and not vo,
                    f'hash-sigs {va} oracle {vo} {L.hss_verify_reason(pk_o, msg, m)}')
            print(f'{label} index {index}: {"equal" if sig_a == sig_o else "DIFFERENT"}', flush=True)
        _trees.clear()
    print('== tally (parameter sets | check | pass | fail)')
    for (label, check), (p, f) in tally.items():
        print(f'{label} | {check} | {p} | {f}')
    print(f'TOTAL pass {sum(p for p, _ in tally.values())} fail {fails}')
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
