"""Validates lms.py against RFC 8554 Appendix F and the NIST ACVP LMS vectors.

usage: python3 -I validate.py RFC8554_TXT ACVP_DIR
ACVP_DIR holds LMS-<kind>-<rev>-{prompt,expectedResults}.json as run.sh extracts them.
Prints one line per check and a tally per (parameter set, check). Exit 1 on any failure.
"""
import collections
import json
import os
import re
import sys

sys.dont_write_bytecode = True  # keep the skill directory read-only
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lms as L  # noqa: E402

tally = collections.Counter()
fails = []


def record(params, check, ok, detail=''):
    tally[(params, check, ok)] += 1
    if not ok:
        fails.append(f'{params} {check} {detail}')
        print(f'FAIL {params} {check} {detail}')


def appendix_f(path):
    """Returns {section title: [(field, bytes)]} from Appendix F. Values start in column 15."""
    lines = open(path, encoding='ascii').read().split('\n')
    start = next(i for i, s in enumerate(lines) if s.startswith('Appendix F.  Test Cases'))
    sections, cur, field = {}, None, None
    for s in lines[start:]:
        if s.startswith('Authors\' Addresses'):
            break
        m = re.match(r'^   (Test Case \d .*)$', s)
        if m:
            cur, field = m.group(1).strip(), None
            sections[cur] = []
            continue
        if cur is None or len(s) < 16 or s.startswith(('McGrew', 'RFC 8554')):
            continue
        name = s[3:15].strip()
        tok = s[15:].split()
        if not tok or not re.fullmatch(r'(?:[0-9a-f]{2})+', tok[0]):
            continue
        if name:
            field = name
        sections[cur].append((field, bytes.fromhex(tok[0])))
    return sections


def rfc_cases(path):
    sec = appendix_f(path)
    cat = {k: b''.join(v for _, v in vals) for k, vals in sec.items()}
    for tc in (1, 2):
        pk, msg, sig = (cat[f'Test Case {tc} {x}'] for x in ('Public Key', 'Message', 'Signature'))
        label = f'RFC8554-F-TC{tc}'
        r = L.hss_verify_reason(pk, msg, sig)
        record(label, 'hss-verify', r is None, r or '')
        print(f'{label} hss-verify: {"VALID" if r is None else r}')
        yield tc, pk, msg, sig, sec


def rfc_regenerate(pk, msg, sig, sec):
    """Test Case 2 gives SEED and I of both trees: rebuild pk and the whole signature."""
    priv = [v for _, v in sec['Test Case 2 Private Key']]
    seed0, I0, seed1, I1 = priv[0] + priv[1], priv[2], priv[3] + priv[4], priv[5]
    lms0, ots0 = int.from_bytes(pk[4:8], 'big'), int.from_bytes(pk[8:12], 'big')
    k0 = L.LmsKey(lms0, ots0, I0, seed0)
    record(f'RFC8554-F-TC2 {k0.lms.name}/{k0.ots.name}', 'keygen(I,SEED) == pub[0] in HSS pk', k0.public_key() == pk[4:])
    s0len = L.lms_sig_split(sig[4:])
    pub1 = sig[4 + s0len:4 + s0len + L.lms_pk_split(sig[4 + s0len:])]
    k1 = L.LmsKey(int.from_bytes(pub1[:4], 'big'), int.from_bytes(pub1[4:8], 'big'), I1, seed1)
    record(f'RFC8554-F-TC2 {k1.lms.name}/{k1.ots.name}', 'keygen(I,SEED) == pub[1] in sig', k1.public_key() == pub1)
    sig1 = sig[4 + len(sig[4:4 + s0len]) + len(pub1):]
    qs = [int.from_bytes(sig[4:8], 'big'), int.from_bytes(sig1[:4], 'big')]
    Cs = [sig[12:12 + k0.ots.n], sig1[8:8 + k1.ots.n]]
    regen = L.hss_sign([k0, k1], qs, Cs, msg)
    record('RFC8554-F-TC2', f'hss-sign(q={qs}) == sig byte for byte', regen == sig)
    print(f'RFC8554-F-TC2 regenerated signature at q={qs}: {"equal" if regen == sig else "DIFFERENT"}')


def mutations(pk, msg, sig):
    """Each mutation must be rejected by the named RFC 8554 step."""
    s0 = L.lms_sig_split(sig[4:])
    p1 = L.lms_pk_split(sig[4 + s0:])
    last = 4 + s0 + p1
    cases = [
        ('Nspk+1 != L', pk, sig[:3] + b'\x00' + sig[4:], '6.3 Nspk + 1 != L'),
        ('L = 0', b'\x00\x00\x00\x00' + pk[4:], b'\xff\xff\xff\xff' + sig[4:], '6 L not in 1..8'),
        ('L = 9', b'\x00\x00\x00\x09' + pk[4:], sig, '6 L not in 1..8'),
        ('trailing byte', pk, sig + b'\x00', '6a.2i LMS signature length'),
        ('last sig truncated', pk, sig[:-1], '6a.2i LMS signature length'),
        ('q = 2^h in last sig', pk, sig[:last] + (2 ** 5).to_bytes(4, 'big') + sig[last + 4:], '6a.2i q >= 2^h'),
        ('otssigtype != pk ots', pk, sig[:last + 4] + (3).to_bytes(4, 'big') + sig[last + 8:], '6a.2c'),
        ('pk[1] unknown lms type', pk, sig[:4 + s0] + b'\x00\x00\x00\xee' + sig[4 + s0 + 4:], '6.2c unknown LMS'),
        ('flip C of sig[0]', pk, sig[:12] + bytes([sig[12] ^ 1]) + sig[13:], '6.4 Tc != T[1]'),
        ('flip last path byte', pk, sig[:-1] + bytes([sig[-1] ^ 1]), '6.4 Tc != T[1]'),
        ('flip message', pk, sig, '6.4 Tc != T[1]'),
        ('pk truncated', pk[:-1], sig, '6.2d LMS public key length'),
    ]
    for name, p, s, want in cases:
        m = msg + b'!' if name == 'flip message' else msg
        r = L.hss_verify_reason(p, m, s)
        ok = r is not None and want in r
        record('RFC8554-F-TC1 mutations', 'rejected at the named step', ok, f'{name}: got {r!r} want {want!r}')
        print(f'mutation {name}: {r}')


def acvp(d):
    def load(kind):
        return (json.load(open(os.path.join(d, f'LMS-{kind}-prompt.json'))),
                json.load(open(os.path.join(d, f'LMS-{kind}-expectedResults.json'))))

    def by_tc(e):
        return {(g['tgId'], t['tcId']): (g, t) for g in e['testGroups'] for t in g['tests']}

    p, e = load('keyGen-1.0')
    ex = by_tc(e)
    for g in p['testGroups']:
        for t in g['tests']:
            k = L.LmsKey(g['lmsMode'], g['lmOtsMode'], bytes.fromhex(t['i']), bytes.fromhex(t['seed']))
            want = bytes.fromhex(ex[(g['tgId'], t['tcId'])][1]['publicKey'])
            record(f'{g["lmsMode"]}/{g["lmOtsMode"]}', 'ACVP keyGen-1.0 pk equal', k.public_key() == want,
                   f'tc {t["tcId"]}')
    for kind in ('sigGen-1.0', 'sigGen-SP800-208'):
        p, e = load(kind)
        ex = by_tc(e)
        pks = {g['tgId']: bytes.fromhex(g['publicKey']) for g in e['testGroups']}
        for g in p['testGroups']:
            for t in g['tests']:
                sig = bytes.fromhex(ex[(g['tgId'], t['tcId'])][1]['signature'])
                r = L.lms_verify_reason(pks[g['tgId']], bytes.fromhex(t['message']), sig, sp800_208=True)
                record(f'{g["lmsMode"]}/{g["lmOtsMode"]}', f'ACVP {kind} expected sig verifies', r is None,
                       f'tc {t["tcId"]}: {r}')
    for kind in ('sigVer-1.0', 'sigVer-SP800-208'):
        p, e = load(kind)
        ex = by_tc(e)
        for g in p['testGroups']:
            pk = bytes.fromhex(g['publicKey'])
            for t in g['tests']:
                r = L.lms_verify_reason(pk, bytes.fromhex(t['message']), bytes.fromhex(t['signature']), sp800_208=True)
                want = str(ex[(g['tgId'], t['tcId'])][1]['testPassed']).lower() == 'true'
                record(f'{g["lmsMode"]}/{g["lmOtsMode"]}', f'ACVP {kind} verdict equal', (r is None) == want,
                       f'tc {t["tcId"]}: oracle {r} expected {want}')
                print(f'ACVP {kind} tg{g["tgId"]} tc{t["tcId"]} expected {want}: {"VALID" if r is None else r}')


def main():
    rfc, acvp_dir = sys.argv[1], sys.argv[2]
    for tc, pk, msg, sig, sec in rfc_cases(rfc):
        if tc == 1:
            mutations(pk, msg, sig)
        else:
            rfc_regenerate(pk, msg, sig, sec)
    acvp(acvp_dir)
    print('== tally (parameter set | check | pass | fail)')
    keys = sorted({(a, b) for a, b, _ in tally})
    for a, b in keys:
        print(f'{a} | {b} | {tally[(a, b, True)]} | {tally[(a, b, False)]}')
    print(f'TOTAL pass {sum(v for (a, b, ok), v in tally.items() if ok)} fail {len(fails)}')
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
