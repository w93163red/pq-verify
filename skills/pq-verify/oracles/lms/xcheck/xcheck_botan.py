"""Cross-checks lms.py against Botan's LMS layer on random inputs, for the SP 800-208 sets
hash-sigs lacks (SHA-256/192, SHAKE256/256, SHAKE256/192) and the SHA-256 sets as a control.

usage: python3 -I xcheck_botan.py BOTAN_LMS [--seed N]
Botan derives the randomizer C as Appendix A's hash with i = 0xFFFD (lm_ots.cpp C_INDEX), the
same rule as hash-sigs. That rule is not in RFC 8554 or SP 800-208, so it lives here.
"""
import os
import random
import subprocess
import sys

sys.dont_write_bytecode = True  # keep the skill directory read-only
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the oracle module one level up
import lms as L  # noqa: E402

FAMILIES = [(0x05, 0x01), (0x0A, 0x05), (0x0F, 0x09), (0x14, 0x0D)]  # (LMS H5 code, LM-OTS W1 code)


class Botan:
    def __init__(self, exe):
        self.p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, line):
        self.p.stdin.write(line + '\n')
        self.p.stdin.flush()
        return self.p.stdout.readline().split()


def main():
    b = Botan(sys.argv[1])
    rng = random.Random(int(sys.argv[sys.argv.index('--seed') + 1]) if '--seed' in sys.argv else 20261124)
    tally, fails = {}, 0

    def rec(label, check, ok, detail=''):
        nonlocal fails
        t = tally.setdefault((label, check), [0, 0])
        t[0 if ok else 1] += 1
        if not ok:
            fails += 1
            print(f'FAIL {label} {check} {detail}', flush=True)

    configs = []
    for lms0, ots0 in FAMILIES:
        configs += [(lms0 + hk, ots0 + wk) for hk in (0, 1) for wk in range(4)]  # H5, H10 x W1..W8
        configs += [(lms0 + 2, ots0 + wk) for wk in (0, 1)]                       # H15 x W1, W2
    for lt, ot in configs:
        lp, op = L.LMS[lt], L.OTS[ot]
        label = f'{lp.name}/{op.name}'
        I, seed = rng.randbytes(16), rng.randbytes(lp.m)
        k = L.LmsKey(lt, ot, I, seed)
        pk_b = bytes.fromhex(b.ask(f'keygen {lt} {ot} {I.hex()} {seed.hex()}')[1])
        pk_o = k.public_key()
        rec(label, 'keygen pk equal', pk_b == pk_o)
        for q in sorted({0, 2 ** lp.h - 1, rng.randrange(2 ** lp.h)}):
            msg = rng.randbytes(rng.choice([0, 1, 57, 300]))
            sig_b = bytes.fromhex(b.ask(f'sign {lt} {ot} {I.hex()} {seed.hex()} {q} {msg.hex() or "-"}')[1])
            C = op.H(I + L.u32(q) + L.u16(0xFFFD) + b'\xff' + seed)
            sig_o = k.sign(q, C, msg)
            rec(label, 'sign equal byte for byte', sig_b == sig_o, f'q {q}')
            rec(label, 'oracle verifies Botan sig', L.lms_verify(pk_b, msg, sig_b, sp800_208=True))
            bad = [sig_o[:-1], sig_o + b'\x00', sig_o[:4] + (2 ** lp.h).to_bytes(4, 'big') + sig_o[8:]]
            for _ in range(4):
                i = rng.randrange(len(sig_o))
                bad.append(sig_o[:i] + bytes([sig_o[i] ^ (1 << rng.randrange(8))]) + sig_o[i + 1:])
            for s in [sig_o] + bad:
                vb = b.ask(f'verify {pk_o.hex()} {msg.hex() or "-"} {s.hex()}') == ['1']
                vo = L.lms_verify(pk_o, msg, s)
                rec(label, 'verify verdicts equal (1 honest, 7 mutated)', vb == vo and vo == (s is sig_o),
                    f'Botan {vb} oracle {vo} {L.lms_verify_reason(pk_o, msg, s)}')
        print(f'{label} done', flush=True)
    print('== tally (parameter set | check | pass | fail)')
    for (label, check), (p, f) in tally.items():
        print(f'{label} | {check} | {p} | {f}')
    print(f'TOTAL pass {sum(p for p, _ in tally.values())} fail {fails}')
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
