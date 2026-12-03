"""Evaluate the cryptol-specs ML-KEM or ML-DSA model on one input, for hand-made test cases.

usage: python3 -I acvp/cryptol_eval.py OP PARAM name=hex ...
       python3 -I acvp/cryptol_eval.py --selftest PARAM ...

OP and the argument names follow difftest/HARNESS.md:
  mlkem.keygen  d z          -> ek then dk          mldsa.keygen  seed                  -> pk then sk
  mlkem.encaps  ek m         -> c then K            mldsa.sign    sk msg ctx iface rnd  -> signature
  mlkem.decaps  dk c         -> K                   mldsa.verify  pk msg sig ctx iface  -> 1 or 0
PARAM is ML-KEM-512/768/1024 or ML-DSA-44/65/87. ML-DSA covers the internal and the external pure
interface (iface=internal|external); rnd empty means deterministic. The model's types fix every
length, so inputs of the wrong length cannot be expressed here. External sign and verify print
REJECT and 0 when the model returns None (for example a context longer than 255 bytes).

--selftest reproduces the first ACVP keyGen vector (and for ML-KEM the first decapsulation
vector) of each PARAM through the same code path. Run it before you trust a value: it shows that
the instantiation, the byte order and the output parsing are right.

Needs cryptol (on PATH or in $SAW_BIN) and the pinned cryptol-specs and ACVP-Server checkouts
(python3 -I fetch/sources.py cryptol-specs ACVP-Server). Scratch files go to $PQ_VERIFY_WORK.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

CACHE = os.environ.get('PQ_VERIFY_CACHE') or os.path.expanduser('~/.cache/pq-verify')
SOURCES = os.environ.get('PQ_VERIFY_SOURCES') or os.path.join(CACHE, 'sources')
WORK = os.environ.get('PQ_VERIFY_WORK') or os.path.join(CACHE, 'work')
KEM = 'Primitive::Asymmetric::KEM::ML_KEM::Instantiations::ML_KEM{}'
DSA = 'Primitive::Asymmetric::Signature::ML_DSA::Instantiations::ML_DSA_{}'


def cryptol_bin():
    saw = os.environ.get('SAW_BIN')
    exe = os.path.join(saw, 'cryptol') if saw else shutil.which('cryptol')
    if not exe or not os.path.exists(exe):
        sys.exit('cryptol not found: put the SAW bin directory on PATH or set SAW_BIN')
    return exe


def byts(h):
    return '([] : [0][8])' if not h else f'(split (0x{h} : [{4 * len(h)}]) : [{len(h) // 2}][8])'


def bits(h):
    return '(zero : [0])' if not h else f'(0x{h} : [{4 * len(h)}])'


def module_and_exprs(op, param, a):
    """Return (module source, [(label, Cryptol expression of a bit vector or Bit)])."""
    n = param.split('-')[-1]
    if op.startswith('mlkem.'):
        head = f'module T where\nimport {KEM.format(n)} as Spec\n'
        if op == 'mlkem.keygen':
            r = f"Spec::KeyGen (Some {byts(a['d'])}) (Some {byts(a['z'])})"
            return head, [('ek', f'join ({r}).0'), ('dk', f'join ({r}).1')]
        if op == 'mlkem.encaps':
            r = f"Spec::Encaps {byts(a['ek'])} (Some {byts(a['m'])})"
            return head, [('c', f'join ({r}).1'), ('K', f'join ({r}).0')]
        if op == 'mlkem.decaps':
            return head, [('K', f"join (Spec::Decaps {byts(a['dk'])} {byts(a['c'])})")]
    if op.startswith('mldsa.'):
        head = f'module T where\nimport {DSA.format(n)} as D\nimport submodule D::TestAPI as R\n'
        internal = a.get('iface', 'external') == 'internal'
        if op == 'mldsa.keygen':
            r = f"R::KeyGen_internal {byts(a['seed'])}"
            return head, [('pk', f'join ({r}).0'), ('sk', f'join ({r}).1')]
        rnd = 'zero' if not a.get('rnd') else byts(a['rnd'])
        if op == 'mldsa.sign' and internal:
            return head, [('sig', f"join (R::Sign_internal {byts(a['sk'])} {bits(a['msg'])} {rnd})")]
        if op == 'mldsa.sign':
            r = f"D::Sign {byts(a['sk'])} {bits(a['msg'])} {byts(a.get('ctx', ''))} (Some {rnd})"
            return head, [('some', f'case {r} of\n    None -> False\n    Some s -> True'),
                          ('sig', f'case {r} of\n    None -> zero\n    Some s -> join s')]
        if op == 'mldsa.verify' and internal:
            return head, [('ok', f"R::Verify_internal {byts(a['pk'])} {bits(a['msg'])} {byts(a['sig'])}")]
        if op == 'mldsa.verify':
            r = f"D::Verify {byts(a['pk'])} {bits(a['msg'])} {byts(a['sig'])} {byts(a.get('ctx', ''))}"
            return head, [('ok', f'case {r} of\n    None -> False\n    Some s -> s')]
    sys.exit(f'unsupported op {op}')


def evaluate(op, param, a):
    head, exprs = module_and_exprs(op, param, a)
    os.makedirs(WORK, exist_ok=True)
    d = tempfile.mkdtemp(prefix='cryptol-eval-', dir=WORK)
    body = head + ''.join(f'\nv{i} = {e}\n' for i, (_, e) in enumerate(exprs))
    open(os.path.join(d, 'T.cry'), 'w').write(body)
    script = ':set base=16\n:set ascii=off\n:l T.cry\n' + ''.join(f':! echo "### {i}"\nv{i}\n' for i in range(len(exprs)))
    open(os.path.join(d, 'run.icry'), 'w').write(script)
    env = dict(os.environ, CRYPTOLPATH=os.path.join(SOURCES, 'cryptol-specs'))
    out = subprocess.run([cryptol_bin(), '-b', 'run.icry'], cwd=d, env=env, capture_output=True, text=True).stdout
    shutil.rmtree(d)
    vals = re.split(r'^### \d+\n', out, flags=re.M)[1:]
    if len(vals) != len(exprs):
        sys.exit('cryptol did not evaluate every expression:\n' + out[-2000:])
    res = {}
    for (label, _), v in zip(exprs, vals):
        v = v.strip().splitlines()[-1].strip()
        if v in ('True', 'False'):
            res[label] = v == 'True'
        elif v.startswith('0x'):
            res[label] = v[2:]
        else:
            sys.exit(f'cannot parse cryptol output for {label}: {v}')
    return res


def answer(op, param, a):
    r = evaluate(op, param, a)
    if op in ('mlkem.keygen', 'mldsa.keygen', 'mlkem.encaps'):
        return ''.join(r[k] for k in r)
    if op == 'mlkem.decaps':
        return r['K']
    if op == 'mldsa.sign':
        return r['sig'] if r.get('some', True) else 'REJECT'
    return '1' if r['ok'] else '0'


def selftest(param):
    acvp = os.path.join(SOURCES, 'ACVP-Server', 'gen-val', 'json-files')

    def first(name, pred=lambda g: True):
        p = json.load(open(os.path.join(acvp, name, 'prompt.json')))
        e = json.load(open(os.path.join(acvp, name, 'expectedResults.json')))
        ex = {(g['tgId'], t['tcId']): t for g in e['testGroups'] for t in g['tests']}
        g = next(g for g in p['testGroups'] if g['parameterSet'] == param and pred(g))
        return g, g['tests'][0], ex[(g['tgId'], g['tests'][0]['tcId'])]
    ok = True
    if param.startswith('ML-KEM'):
        g, t, e = first('ML-KEM-keyGen-FIPS203')
        checks = [('keygen', answer('mlkem.keygen', param, dict(d=t['d'], z=t['z'])), (e['ek'] + e['dk']).lower())]
        g, t, e = first('ML-KEM-encapDecap-FIPS203', lambda g: g.get('function') == 'decapsulation')
        checks.append(('decaps', answer('mlkem.decaps', param, dict(dk=t.get('dk', g.get('dk')), c=t['c'])), e['k'].lower()))
    else:
        g, t, e = first('ML-DSA-keyGen-FIPS204')
        checks = [('keygen', answer('mldsa.keygen', param, dict(seed=t['seed'])), (e['pk'] + e['sk']).lower())]
    for name, got, want in checks:
        good = got.lower() == want
        ok &= good
        print(f'{param} {name}: {"match" if good else "MISMATCH"}')
    return ok


def main(argv):
    if argv and argv[0] == '--selftest':
        return 0 if all([selftest(p) for p in argv[1:]]) else 1
    op, param, *kv = argv
    a = dict(x.split('=', 1) for x in kv)
    print(answer(op, param, a))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
