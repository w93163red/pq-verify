"""Checks xmss.py's parameter table against the spec texts, and self-consistency of sign/verify.

usage: python3 -I validate.py RFC8391_TXT SP800_208_TXT
  1. every row of RFC 8391 Sections 5.3, 5.4 and 8 and of SP 800-208 Tables 10-17 (name, OID, n, len,
     h, d, hash) equals the oracle's table, and the oracle has no set the texts lack
  2. signature sizes equal RFC 8391 Section 5.3.1 for the six XMSS-SHA2 rows
  3. for one small set per hash family: oracle signatures verify, 9 mutations are rejected at the
     expected check
"""
import os
import random
import re
import sys

sys.dont_write_bytecode = True  # keep the skill directory read-only
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xmss as X  # noqa: E402

HASH_OF = {('SHA2-256', 32): 'SHA2_256', ('SHA2-512', 64): 'SHA2_512', ('SHAKE128', 32): 'SHAKE_256',
           ('SHAKE256', 64): 'SHAKE_512'}
fails = []
passes = 0


def check(ok, what):
    global passes
    if ok:
        passes += 1
    else:
        fails.append(what)
        print('FAIL', what)


def rfc_rows(txt):
    rows = {}
    for m in re.finditer(r'\|\s+(XMSS(?:MT)?-[A-Z0-9_/]+)\s+\|\s+(SHA2-256|SHA2-512|SHAKE128|SHAKE256)\s+\|\s+(\d+)\s+\|'
                         r'\s+16\s+\|\s+(\d+)\s+\|\s+(\d+)\s+\|(?:\s+(\d+)\s+\|)?', txt):
        name, hf, n, ln, h, d = m.groups()
        rows[name] = dict(hash=HASH_OF[(hf, int(n))], n=int(n), len=int(ln), h=int(h), d=int(d or 1))
    for m in re.finditer(r'\|\s+0x([0-9A-F]{8})\s+\|\s+(XMSS(?:MT)?-[A-Z0-9_/]+)\s+\|', txt):
        rows[m.group(2)]['oid'] = int(m.group(1), 16)
    return rows


def sp_rows(txt):
    rows = {}
    for m in re.finditer(r'(XMSS(?:MT)?-(SHA2|SHAKE256)_[0-9/]+_(\d+))\s+0x([0-9A-F]{8})\s+(\d+)\s+16\s+(\d+)\s+(\d+)'
                         r'(?:[ \t]+(\d+))?', txt):
        name, fam, bits, oid, n, ln, h, d = m.groups()
        hsh = {('SHA2', '256'): 'SHA2_256', ('SHA2', '192'): 'SHA2_192', ('SHAKE256', '256'): 'SHAKE256_256',
               ('SHAKE256', '192'): 'SHAKE256_192'}[(fam, bits)]
        rows[name] = dict(hash=hsh, n=int(n), len=int(ln), h=int(h), d=int(d or 1), oid=int(oid, 16))
    return rows


def table_checks(rfc_txt, sp_txt):
    rfc, sp = rfc_rows(rfc_txt), sp_rows(sp_txt)
    print(f'RFC 8391 rows {len(rfc)}, SP 800-208 rows {len(sp)}')
    for name, r in sp.items():
        if name in rfc:
            check(rfc[name] == r, f'{name}: RFC 8391 {rfc[name]} != SP 800-208 {r}')
    texts = {**rfc, **sp}
    check(set(texts) == set(X.PARAMS), f'name sets differ: {sorted(set(texts) ^ set(X.PARAMS))}')
    for name, r in texts.items():
        P = X.PARAMS.get(name)
        got = P and dict(hash=P.hash, n=P.n, len=P.len, h=P.h, d=P.d, oid=P.oid)
        check(got == r, f'{name}: oracle {got} != text {r}')
        check(P is None or P.approved == (name in sp), f'{name}: approved flag')
    for m in re.finditer(r'\|\s+(XMSS-SHA2_\d+_\d+)\s+\|\s+([\d,]+)\s+\|', rfc_txt):
        name, size = m.group(1), int(m.group(2).replace(',', ''))
        check(X.PARAMS[name].sig_bytes == size, f'{name}: sig size {X.PARAMS[name].sig_bytes} != RFC {size}')
        print(f'{name} signature bytes {X.PARAMS[name].sig_bytes} (RFC 8391 5.3.1: {size})')


def self_checks():
    rng = random.Random(8391)
    picks = ['XMSSMT-SHA2_20/4_256', 'XMSSMT-SHA2_20/4_512', 'XMSSMT-SHAKE_20/4_256', 'XMSSMT-SHAKE_20/4_512',
             'XMSSMT-SHA2_20/4_192', 'XMSSMT-SHAKE256_20/4_256', 'XMSSMT-SHAKE256_20/4_192']
    for name in picks:
        P = X.PARAMS[name]
        for method in ('sp800-208', 'rfc8391'):
            k = X.Key(P, *(rng.randbytes(P.n) for _ in range(3)), method=method)
            pk, idx, msg = k.public_key(), rng.randrange(2 ** P.h), rng.randbytes(20)
            sig = k.sign(idx, msg)
            check(X.verify(P.family, pk, msg, sig), f'{name} {method}: own signature rejected')
            ib, n = P.idx_bytes, P.n
            muts = [
                ('message', pk, msg + b'.', sig, 'computed root'),
                ('idx + 1', pk, msg, (idx ^ 1).to_bytes(ib, 'big') + sig[ib:], 'computed root'),
                ('idx = 2^h', pk, msg, (2 ** P.h).to_bytes(ib, 'big') + sig[ib:], 'idx_sig >= 2^h'),
                ('r', pk, msg, sig[:ib] + bytes([sig[ib] ^ 1]) + sig[ib + 1:], 'computed root'),
                ('last auth node', pk, msg, sig[:-1] + bytes([sig[-1] ^ 1]), 'computed root'),
                ('sig + 1 byte', pk, msg, sig + b'\x00', 'signature length'),
                ('sig - 1 byte', pk, msg, sig[:-1], 'signature length'),
                ('pk OID unknown', b'\x00\x00\x00\x00' + pk[4:], msg, sig, 'unknown'),
                ('pk SEED', pk[:-1] + bytes([pk[-1] ^ 1]), msg, sig, 'computed root'),
            ]
            for what, p2, m2, s2, want in muts:
                r = X.verify_reason(P.family, p2, m2, s2)
                check(r is not None and want in r, f'{name} {method} mutation {what}: {r!r}, want {want!r}')
        print(f'{name}: sign/verify and 9 mutations, both key derivations')


def main():
    table_checks(open(sys.argv[1], encoding='ascii').read(), open(sys.argv[2], encoding='utf-8', errors='replace').read())
    self_checks()
    print(f'TOTAL pass {passes} fail {len(fails)}')
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
