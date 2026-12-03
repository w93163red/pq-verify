"""Write differential-test cases as TSV lines: id, op, param, args, expect.

usage: python3 -I cases.py ALG [--param NAME ...] [--random N] [--seed S] > cases.tsv
ALG is mlkem, mldsa, slhdsa, lms or xmss.

Every line is one call into the implementation under test:
  id      unique case name (acvp/<file>/tg<g>/tc<c>, or oracle/<n>, or oracle/<n>/mut<k>)
  op      <alg>.<operation>, see README.md for the list and the argument names
  param   parameter-set name as ACVP spells it (ML-KEM-1024, SLH-DSA-SHA2-128f, ...)
  args    comma-separated name=hex pairs; text values (iface, ph) are plain words
  expect  hex output (concatenated in the order README.md gives) or 1 / 0 for a verdict

Cases come from the NIST ACVP vectors in $PQ_VERIFY_SOURCES/ACVP-Server (default ~/.cache/pq-verify/sources).
For slhdsa, lms and xmss, --random N adds N oracle-made signatures per parameter set (SLH-DSA:
each f set, plus two pre-hash signatures per case, so --random 1 already covers all 12 hash
functions; LMS: four LMS sets and
two two-level HSS sets; XMSS: four XMSS^MT sets), each with mutated copies whose verdict the
oracle also decides. ACVP is the
external authority; the oracle covers inputs ACVP does not. ACVP has no XMSS vectors, so xmss
cases are oracle-made only (default --random 1). ML-KEM and ML-DSA cases come from ACVP only.
"""
import argparse
import json
import os
import random
import sys

sys.dont_write_bytecode = True  # keep the skill directory read-only

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JSON = os.path.join((os.environ.get('PQ_VERIFY_SOURCES') or os.path.join((os.environ.get('PQ_VERIFY_CACHE') or os.path.expanduser('~/.cache/pq-verify')), 'sources')), 'ACVP-Server', 'gen-val', 'json-files')


def acvp(name):
    """Yield (group, test, expected) for one ACVP vector directory."""
    d = os.path.join(JSON, name)
    if not os.path.isdir(d):
        sys.exit(f'missing {d}: run python3 -I fetch/sources.py ACVP-Server (or set PQ_VERIFY_SOURCES)')
    p = json.load(open(os.path.join(d, 'prompt.json')))
    e = json.load(open(os.path.join(d, 'expectedResults.json')))
    exp = {(g['tgId'], t['tcId']): t for g in e['testGroups'] for t in g['tests']}
    for g in p['testGroups']:
        for t in g['tests']:
            yield g, t, exp[(g['tgId'], t['tcId'])]


def line(cid, op, param, args, expect):
    a = ','.join(f'{k}={v}' for k, v in args.items())
    return f'{cid}\t{op}\t{param}\t{a}\t{expect.lower() if isinstance(expect, str) and expect != 'REJECT' else expect}'


def verdict(t):
    return 1 if str(t['testPassed']).lower() == 'true' else 0


def mlkem(params, out):
    ct_done = set()
    for g, t, e in acvp('ML-KEM-keyGen-FIPS203'):
        if g['parameterSet'] in params:
            out(line(f"acvp/keyGen/tg{g['tgId']}/tc{t['tcId']}", 'mlkem.keygen', g['parameterSet'],
                     dict(d=t['d'], z=t['z']), e['ek'] + e['dk']))
    for g, t, e in acvp('ML-KEM-encapDecap-FIPS203'):
        if g['parameterSet'] not in params:
            continue
        cid, ps, fn = f"acvp/encapDecap/tg{g['tgId']}/tc{t['tcId']}", g['parameterSet'], g['function']
        if fn == 'encapsulation':
            out(line(cid, 'mlkem.encaps', ps, dict(ek=t['ek'], m=t['m']), e['c'] + e['k']))
        elif fn == 'decapsulation':
            dk = t.get('dk', g.get('dk'))
            out(line(cid, 'mlkem.decaps', ps, dict(dk=dk, c=t['c']), e['k']))
            if ps not in ct_done:  # FIPS 203 section 7.3 ciphertext type check, from one valid key
                ct_done.add(ps)
                c = t['c']
                for tag, cc, ok in (('len', c, 1), ('len-1', c[:-2], 0), ('len+1', c + '00', 0), ('empty', '', 0)):
                    out(line(f'{cid}/ctcheck-{tag}', 'mlkem.ctcheck', ps, dict(dk=dk, c=cc), ok))
        elif fn == 'encapsulationKeyCheck':
            out(line(cid, 'mlkem.ekcheck', ps, dict(ek=t['ek']), verdict(e)))
        elif fn == 'decapsulationKeyCheck':
            out(line(cid, 'mlkem.dkcheck', ps, dict(dk=t['dk']), verdict(e)))


CTX256 = '00' * 256  # FIPS 204 Alg 2/3, FIPS 205 Alg 22/24: |ctx| > 255 fails signing, and verify is false


def ctx256(out, cid, op, ps, args, want):
    out(line(cid + '/ctx256', op, ps, dict(args, ctx=CTX256), want))


def mldsa(params, out):
    ctx_done = set()
    for g, t, e in acvp('ML-DSA-keyGen-FIPS204'):
        if g['parameterSet'] in params:
            out(line(f"acvp/keyGen/tg{g['tgId']}/tc{t['tcId']}", 'mldsa.keygen', g['parameterSet'],
                     dict(seed=t['seed']), e['pk'] + e['sk']))
    for g, t, e in acvp('ML-DSA-sigGen-FIPS204'):
        if g['parameterSet'] not in params or g.get('externalMu'):
            continue
        args = dict(sk=t['sk'], msg=t['message'], ctx=t.get('context', ''), iface=g['signatureInterface'],
                    ph=t.get('hashAlg', '') if g.get('preHash') == 'preHash' else '',
                    rnd='' if g['deterministic'] else t['rnd'])
        out(line(f"acvp/sigGen/tg{g['tgId']}/tc{t['tcId']}", 'mldsa.sign', g['parameterSet'], args, e['signature']))
        if ('s', g['parameterSet']) not in ctx_done and args['iface'] == 'external' and not args['ph']:
            ctx_done.add(('s', g['parameterSet']))
            ctx256(out, f"acvp/sigGen/tg{g['tgId']}/tc{t['tcId']}", 'mldsa.sign', g['parameterSet'], args, 'REJECT')
    for g, t, e in acvp('ML-DSA-sigVer-FIPS204'):
        if g['parameterSet'] not in params or g.get('externalMu'):
            continue
        args = dict(pk=t.get('pk', g.get('pk')), msg=t['message'], sig=t['signature'], ctx=t.get('context', ''),
                    iface=g['signatureInterface'], ph=t.get('hashAlg', '') if g.get('preHash') == 'preHash' else '')
        out(line(f"acvp/sigVer/tg{g['tgId']}/tc{t['tcId']}", 'mldsa.verify', g['parameterSet'], args, verdict(e)))
        if ('v', g['parameterSet']) not in ctx_done and args['iface'] == 'external' and not args['ph'] and verdict(e):
            ctx_done.add(('v', g['parameterSet']))
            ctx256(out, f"acvp/sigVer/tg{g['tgId']}/tc{t['tcId']}", 'mldsa.verify', g['parameterSet'], args, 0)


PREHASH = ['SHA2-224', 'SHA2-256', 'SHA2-384', 'SHA2-512', 'SHA2-512/224', 'SHA2-512/256',
           'SHA3-224', 'SHA3-256', 'SHA3-384', 'SHA3-512', 'SHAKE-128', 'SHAKE-256']


def slhdsa(params, out, n_random, rng):
    ctx_done = set()
    for g, t, e in acvp('SLH-DSA-keyGen-FIPS205'):
        if g['parameterSet'] in params:
            out(line(f"acvp/keyGen/tg{g['tgId']}/tc{t['tcId']}", 'slhdsa.keygen', g['parameterSet'],
                     dict(sk_seed=t['skSeed'], sk_prf=t['skPrf'], pk_seed=t['pkSeed']), e['pk'] + e['sk']))
    for kind in ('sigGen', 'sigVer'):
        for g, t, e in acvp(f'SLH-DSA-{kind}-FIPS205'):
            if g['parameterSet'] not in params:
                continue
            ext = g['signatureInterface'] == 'external'
            common = dict(msg=t['message'], ctx=t.get('context', '') if ext else '', iface=g['signatureInterface'],
                          ph=t.get('hashAlg', '') if ext and g.get('preHash') == 'preHash' else '')
            cid = f"acvp/{kind}/tg{g['tgId']}/tc{t['tcId']}"
            first = (kind, g['parameterSet']) not in ctx_done and ext and not common['ph']
            if kind == 'sigGen':
                args = dict(sk=t['sk'], **common, addrnd=t.get('additionalRandomness', ''))
                out(line(cid, 'slhdsa.sign', g['parameterSet'], args, e['signature']))
                if first:
                    ctx_done.add((kind, g['parameterSet']))
                    ctx256(out, cid, 'slhdsa.sign', g['parameterSet'], args, 'REJECT')
            else:
                args = dict(pk=t['pk'], sig=t['signature'], **common)
                out(line(cid, 'slhdsa.verify', g['parameterSet'], args, verdict(e)))
                if first and verdict(e):
                    ctx_done.add((kind, g['parameterSet']))
                    ctx256(out, cid, 'slhdsa.verify', g['parameterSet'], args, 0)
                    # FIPS 205 Alg 20 line 1: a signature of the wrong length returns false.
                    out(line(cid + '/check/sig-append-byte', 'slhdsa.verify', g['parameterSet'], dict(args, sig=args['sig'] + '00'), 0))
                    out(line(cid + '/check/sig-cut-byte', 'slhdsa.verify', g['parameterSet'], dict(args, sig=args['sig'][:-2]), 0))
    if n_random:
        sys.path.insert(0, os.path.join(ROOT, 'oracles', 'slhdsa'))
        from fips205 import SLH_DSA
        fast = [p for p in params if p.endswith('f')] or list(params)
        for n in range(n_random * len(fast)):
            ps = fast[n % len(fast)]
            s = SLH_DSA(ps)
            pk, sk = s.slh_keygen_internal(*(rng.randbytes(s.n) for _ in range(3)))
            msg, ctx = rng.randbytes(rng.choice([0, 1, 33, 200])), rng.randbytes(rng.choice([0, 1, 255]))
            sig = s.slh_sign(msg, ctx, sk, None)
            base = dict(pk=pk.hex(), msg=msg.hex(), ctx=ctx.hex(), iface='external', ph='')
            out(line(f'oracle/{n}', 'slhdsa.verify', ps, dict(base, sig=sig.hex()), 1))
            for k, m in enumerate(mutations(sig, rng)):
                out(line(f'oracle/{n}/mut{k}', 'slhdsa.verify', ps, dict(base, sig=m.hex()), int(bool(s.slh_verify(msg, m, ctx, pk)))))
            # Pre-hash signatures for every hash function in turn: ACVP has no valid pre-hash
            # sigVer vector for some of them (SHA3-224 and SHAKE-128 at the pinned commit).
            for ph in (PREHASH[(2 * n) % len(PREHASH)], PREHASH[(2 * n + 1) % len(PREHASH)]):
                psig = s.hash_slh_sign(msg, ctx, ph, sk, None)
                pbase = dict(base, ph=ph)
                out(line(f'oracle/{n}/ph-{ph}', 'slhdsa.verify', ps, dict(pbase, sig=psig.hex()), 1))
                pm = mutations(psig, rng)[2]
                out(line(f'oracle/{n}/ph-{ph}/mut0', 'slhdsa.verify', ps, dict(pbase, sig=pm.hex()),
                         int(bool(s.hash_slh_verify(msg, pm, ctx, ph, pk)))))


def lms(params, out, n_random, rng):
    sys.path.insert(0, os.path.join(ROOT, 'oracles', 'lms'))
    import lms as L
    for g, t, e in acvp('LMS-keyGen-1.0'):
        ps = f"{g['lmsMode']}/{g['lmOtsMode']}"
        if not params or ps in params:
            out(line(f"acvp/keyGen-1.0/tg{g['tgId']}/tc{t['tcId']}", 'lms.keygen', ps, dict(I=t['i'], seed=t['seed']), e['publicKey']))
    for rev in ('1.0', 'SP800-208'):
        for kind in ('sigGen', 'sigVer'):
            exp_pk = {}
            for g, t, e in acvp(f'LMS-{kind}-{rev}'):
                ps = f"{g['lmsMode']}/{g['lmOtsMode']}"
                if params and ps not in params:
                    continue
                if kind == 'sigVer':
                    args, want = dict(pk=g['publicKey'], msg=t['message'], sig=t['signature']), verdict(e)
                else:
                    if not exp_pk:
                        d = os.path.join(JSON, f'LMS-{kind}-{rev}', 'expectedResults.json')
                        exp_pk = {gg['tgId']: gg['publicKey'] for gg in json.load(open(d))['testGroups']}
                    args, want = dict(pk=exp_pk[g['tgId']], msg=t['message'], sig=e['signature']), 1
                out(line(f"acvp/{kind}-{rev}/tg{g['tgId']}/tc{t['tcId']}", 'lms.verify', ps, args, want))
    pairs = [('LMS_SHA256_M32_H5', 'LMOTS_SHA256_N32_W8'), ('LMS_SHA256_M24_H5', 'LMOTS_SHA256_N24_W1'),
             ('LMS_SHAKE_M32_H5', 'LMOTS_SHAKE_N32_W4'), ('LMS_SHAKE_M24_H5', 'LMOTS_SHAKE_N24_W2')]
    for n in range(n_random * len(pairs)):
        lm, ot = pairs[n % len(pairs)]
        key = L.LmsKey(lm, ot, rng.randbytes(16), rng.randbytes(L.lms_param(lm).m))
        q, msg = rng.randrange(32), rng.randbytes(rng.choice([0, 1, 40]))
        sig = key.sign(q, rng.randbytes(L.ots_param(ot).n), msg)
        pk = key.public_key()
        out(line(f'oracle/{n}', 'lms.verify', f'{lm}/{ot}', dict(pk=pk.hex(), msg=msg.hex(), sig=sig.hex()), 1))
        for k, m in enumerate(mutations(sig, rng)):
            out(line(f'oracle/{n}/mut{k}', 'lms.verify', f'{lm}/{ot}', dict(pk=pk.hex(), msg=msg.hex(), sig=m.hex()),
                     int(L.lms_verify(pk, msg, m))))
    hss(out, n_random, rng)
    lms_checks(params, out)


def hss(out, n_random, rng):
    import lms as L
    pairs = [('LMS_SHA256_M32_H5', 'LMOTS_SHA256_N32_W8'), ('LMS_SHA256_M24_H5', 'LMOTS_SHA256_N24_W4')]
    for n in range(n_random * len(pairs)):
        lm, ot = pairs[n % len(pairs)]
        keys = [L.LmsKey(lm, ot, rng.randbytes(16), rng.randbytes(L.lms_param(lm).m)) for _ in range(2)]
        qs, Cs = [rng.randrange(32) for _ in keys], [rng.randbytes(L.ots_param(ot).n) for _ in keys]
        msg = rng.randbytes(rng.choice([0, 1, 40]))
        pk, sig = L.hss_public_key(keys), L.hss_sign(keys, qs, Cs, msg)
        out(line(f'oracle/hss{n}', 'hss.verify', f'HSS-L2/{lm}/{ot}', dict(pk=pk.hex(), msg=msg.hex(), sig=sig.hex()), 1))
        for k, m in enumerate(mutations(sig, rng)):
            out(line(f'oracle/hss{n}/mut{k}', 'hss.verify', f'HSS-L2/{lm}/{ot}', dict(pk=pk.hex(), msg=msg.hex(), sig=m.hex()),
                     int(L.hss_verify(pk, msg, m))))


def xmss(params, out, n_random, rng):
    sys.path.insert(0, os.path.join(ROOT, 'oracles', 'xmss'))
    import xmss as X
    names = params or ['XMSSMT-SHA2_20/4_256', 'XMSSMT-SHAKE256_20/4_192', 'XMSSMT-SHA2_20/4_192', 'XMSSMT-SHAKE256_20/4_256']
    for n in range(n_random * len(names)):
        P = X.PARAMS[names[n % len(names)]]
        k = X.Key(P, *(rng.randbytes(P.n) for _ in range(3)))
        idx, msg = rng.randrange(2 ** P.h), rng.randbytes(rng.choice([0, 1, 40]))
        pk, sig = k.public_key(), k.sign(idx, msg)
        out(line(f'oracle/{n}', 'xmss.verify', P.name, dict(pk=pk.hex(), msg=msg.hex(), sig=sig.hex()), 1))
        for j, m in enumerate(mutations(sig, rng)):
            out(line(f'oracle/{n}/mut{j}', 'xmss.verify', P.name, dict(pk=pk.hex(), msg=msg.hex(), sig=m.hex()),
                     int(X.verify(P.family, pk, msg, m))))
    xmss_checks(names[:1], out)


def u32(x):
    return x.to_bytes(4, 'big')


def lms_checks(params, out):
    """Verifier input checks V1-V6 of checklists/checklist-lms-xmss.md, always generated.

    The public key and the signature are changed one field at a time. The validated oracle
    decides every expected value, so a case passes only if the verifier rejects exactly what
    RFC 8554 Algorithms 6 and 6a reject. Case ids start with check/<checklist id>/.
    """
    import lms as L
    pairs = [('LMS_SHA256_M32_H5', 'LMOTS_SHA256_N32_W8'), ('LMS_SHA256_M24_H5', 'LMOTS_SHA256_N24_W1'),
             ('LMS_SHAKE_M32_H5', 'LMOTS_SHAKE_N32_W4'), ('LMS_SHAKE_M24_H5', 'LMOTS_SHAKE_N24_W2')]
    for lm, ot in pairs:
        ps = f'{lm}/{ot}'
        if params and ps not in params:
            continue
        rng = random.Random(f'check/{ps}')
        key = L.LmsKey(lm, ot, rng.randbytes(16), rng.randbytes(L.lms_param(lm).m))
        msg = rng.randbytes(40)
        sig, pk = key.sign(5, rng.randbytes(L.ots_param(ot).n), msg), key.public_key()
        o, m = L.ots_param(ot), L.lms_param(lm)
        other_ots = [t for t in L.OTS if t != o.typecode and (L.OTS[t].hash == o.hash or t in (0x01, 0x05))]
        other_lms = [t for t in L.LMS if t != m.typecode and (L.LMS[t].hash == m.hash and L.LMS[t].h == 10 or t in (0x05, 0x0A))]
        variants = [('V1', 'pk-append-byte', pk + b'\x00', sig), ('V1', 'pk-append-16-bytes', pk + bytes(16), sig),
                    ('V1', 'pk-cut-byte', pk[:-1], sig), ('V1', 'pk-7-bytes', pk[:7], sig)]
        variants += [('V2', f'pk-otstype-{t:#x}', pk[:4] + u32(t) + pk[8:], sig) for t in other_ots]
        variants += [('V3', f'pk-lmstype-{t:#x}', u32(t) + pk[4:], sig) for t in other_lms]
        variants += [('V4', 'sig-q-2^h', pk, u32(2 ** m.h) + sig[4:]), ('V4', 'sig-q-ffffffff', pk, u32(0xFFFFFFFF) + sig[4:]),
                     ('V5', 'sig-append-byte', pk, sig + b'\x00'), ('V5', 'sig-cut-byte', pk, sig[:-1])]
        out(line(f'check/base/{ps}', 'lms.verify', ps, dict(pk=pk.hex(), msg=msg.hex(), sig=sig.hex()), 1))
        for cid, d, k, s in variants:
            out(line(f'check/{cid}/{ps}/{d}', 'lms.verify', ps, dict(pk=k.hex(), msg=msg.hex(), sig=s.hex()),
                     int(L.lms_verify(k, msg, s))))
    for lm, ot in [('LMS_SHA256_M32_H5', 'LMOTS_SHA256_N32_W8'), ('LMS_SHA256_M24_H5', 'LMOTS_SHA256_N24_W4')]:
        ps = f'HSS-L2/{lm}/{ot}'
        rng = random.Random(f'check/{ps}')
        keys = [L.LmsKey(lm, ot, rng.randbytes(16), rng.randbytes(L.lms_param(lm).m)) for _ in range(2)]
        msg = rng.randbytes(40)
        pk = L.hss_public_key(keys)
        sig = L.hss_sign(keys, [3, 7], [rng.randbytes(L.ots_param(ot).n) for _ in keys], msg)
        other = 0x01 if L.ots_param(ot).typecode != 0x01 else 0x02
        variants = [('V1', 'pk-append-byte', pk + b'\x00', sig), ('V2', f'pk-otstype-{other:#x}', pk[:8] + u32(other) + pk[12:], sig),
                    ('V6', 'pk-L-0', u32(0) + pk[4:], sig), ('V6', 'pk-L-1', u32(1) + pk[4:], sig),
                    ('V6', 'pk-L-3', u32(3) + pk[4:], sig), ('V6', 'pk-L-9', u32(9) + pk[4:], sig),
                    ('V6', 'sig-Nspk-ffffffff', pk, u32(0xFFFFFFFF) + sig[4:])]
        out(line(f'check/base/{ps}', 'hss.verify', ps, dict(pk=pk.hex(), msg=msg.hex(), sig=sig.hex()), 1))
        for cid, d, k, s in variants:
            out(line(f'check/{cid}/{ps}/{d}', 'hss.verify', ps, dict(pk=k.hex(), msg=msg.hex(), sig=s.hex()),
                     int(L.hss_verify(k, msg, s))))


def xmss_checks(names, out):
    """Verifier input checks V10-V12 of checklists/checklist-lms-xmss.md, always generated.

    The oracle follows the XDR sizes fixed per OID, so these are the RFC 8391 formats. A
    verifier that accepts one of them is a missing-check or a mismatch, as the checklist says.
    """
    import xmss as X
    for name in names:
        P = X.PARAMS[name]
        rng = random.Random(f'check/{name}')
        k = X.Key(P, *(rng.randbytes(P.n) for _ in range(3)))
        msg = rng.randbytes(40)
        pk, sig = k.public_key(), k.sign(9, msg)
        idx_max = (2 ** P.h).to_bytes(P.idx_bytes, 'big') if 2 ** P.h < 256 ** P.idx_bytes else None
        variants = [('V12', 'pk-append-byte', pk + b'\x00', sig), ('V12', 'pk-cut-byte', pk[:-1], sig),
                    ('V12', 'pk-oid-ffffffff', u32(0xFFFFFFFF) + pk[4:], sig),
                    ('V10', 'sig-append-byte', pk, sig + b'\x00'), ('V10', 'sig-cut-byte', pk, sig[:-1])]
        if idx_max:
            variants.append(('V11', 'sig-idx-2^h', pk, idx_max + sig[P.idx_bytes:]))
        out(line(f'check/base/{name}', 'xmss.verify', name, dict(pk=pk.hex(), msg=msg.hex(), sig=sig.hex()), 1))
        for cid, d, kk, s in variants:
            out(line(f'check/{cid}/{name}/{d}', 'xmss.verify', name, dict(pk=kk.hex(), msg=msg.hex(), sig=s.hex()),
                     int(X.verify(P.family, kk, msg, s))))


def mutations(sig, rng):
    """One flipped bit at the start, middle and end, one byte appended, one byte removed."""
    out = []
    for i in (0, 4, len(sig) // 2, len(sig) - 1):
        out.append(sig[:i] + bytes([sig[i] ^ (1 << rng.randrange(8))]) + sig[i + 1:])
    return out + [sig + b'\x00', sig[:-1]]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('alg', choices=['mlkem', 'mldsa', 'slhdsa', 'lms', 'xmss'])
    ap.add_argument('--param', action='append', default=[], help='parameter set to keep (repeatable; default all)')
    ap.add_argument('--random', type=int, default=0, help='oracle-made cases per parameter set (slhdsa, lms, xmss)')
    ap.add_argument('--seed', type=int, default=1)
    a = ap.parse_args()
    out = print
    defaults = {'mlkem': ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'], 'mldsa': ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'],
                'slhdsa': [f'SLH-DSA-{h}-{b}{v}' for h in ('SHA2', 'SHAKE') for b in (128, 192, 256) for v in 'sf'],
                'lms': [], 'xmss': []}
    params = a.param or defaults[a.alg]
    rng = random.Random(a.seed)
    if a.alg == 'mlkem':
        mlkem(params, out)
    elif a.alg == 'mldsa':
        mldsa(params, out)
    elif a.alg == 'slhdsa':
        slhdsa(params, out, a.random, rng)
    elif a.alg == 'lms':
        lms(params, out, a.random, rng)
    else:
        xmss(params, out, a.random or 1, rng)
    return 0


if __name__ == '__main__':
    sys.exit(main())
