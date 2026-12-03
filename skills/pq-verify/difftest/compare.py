"""Compare adapter output with the expected values, and build the negative controls.

usage: python3 -I compare.py check CASES RESULTS [KNOWN]  prints PASS / FAIL / SKIP per case and a TOTAL
       python3 -I compare.py negatives CASES RESULTS    prints two cases that must FAIL (see README)

CASES is the TSV from cases.py (id, op, param, args, expect). RESULTS has one adapter output line
per case, in the same order (HARNESS.md). KNOWN is an optional file of case ids that are known
findings: a failing known case prints KNOWN and does not fail the run, and a known case that now
passes prints NOW-PASSES (fixed, or the finding was wrong). Exit status of `check` is 1 on any
other FAIL or on a line count mismatch.
"""
import collections
import sys


def load(cases_path, results_path):
    cases = [l.rstrip('\n').split('\t') for l in open(cases_path) if l.strip()]
    results = [l.rstrip('\n') for l in open(results_path)]
    return cases, results


def verdict_op(op):
    return op.endswith(('.verify', 'check'))


def judge(op, got, want):
    """Return PASS, FAIL or SKIP for one case."""
    word = got.split(' ', 1)[0]
    if word == 'UNSUPPORTED':
        return 'SKIP'
    if want == 'REJECT':  # the spec says the operation must fail on this input
        return 'PASS' if word == 'REJECTED' else 'FAIL'
    if verdict_op(op):
        return 'PASS' if got == want else 'FAIL'
    return 'PASS' if got.lower() == want.lower() else 'FAIL'


def check(cases, results, known=frozenset()):
    if len(results) != len(cases):
        print(f'HARNESS ERROR: {len(cases)} requests but {len(results)} output lines')
        return 1
    tally = collections.defaultdict(collections.Counter)
    for (cid, op, param, args, want), got in zip(cases, results):
        r = judge(op, got, want)
        if cid in known:
            r = 'KNOWN' if r == 'FAIL' else ('NOW-PASSES' if r == 'PASS' else r)
        tally[op][r] += 1
        if r in ('KNOWN', 'NOW-PASSES'):
            print(f'{r} {cid} {op} {param} got={got[:72]} want={want[:72]}')
        elif r == 'PASS':
            print(f'PASS {cid}')
        elif r == 'SKIP':
            print(f'SKIP {cid} {got}')
        else:
            print(f'FAIL {cid} {op} {param} got={got[:72]} want={want[:72]}')
    for op in sorted(tally):
        t = tally[op]
        extra = f' known {t["KNOWN"]} now-passes {t["NOW-PASSES"]}' if t['KNOWN'] or t['NOW-PASSES'] else ''
        print(f'op {op}: pass {t["PASS"]} fail {t["FAIL"]} skip {t["SKIP"]}{extra}')
    tot = sum(tally.values(), collections.Counter())
    extra = f' known {tot["KNOWN"]} now-passes {tot["NOW-PASSES"]}' if known else ''
    print(f'TOTAL pass {tot["PASS"]} fail {tot["FAIL"]} skip {tot["SKIP"]}{extra}')
    return 1 if tot['FAIL'] else 0


def flip_hex(h):
    return ('1' if h[:1] != '1' else '2') + h[1:]


def negatives(cases, results):
    """neg-expect: a passing case with its expected value changed (tests the comparison).
    neg-input: for every op with a passing case that is not a check op, one passing case with one
    input changed and the old expected value kept; the harness must now produce something else
    (tests that each op really calls the library)."""
    passing = [c for c, g in zip(cases, results) if judge(c[1], g, c[4]) == 'PASS' and c[4] != 'REJECT']
    if not passing:
        return
    cid, op, param, args, want = passing[0]
    bad = {'1': '0', '0': '1'}.get(want) or flip_hex(want)
    print('\t'.join([cid + '/neg-expect', op, param, args, bad]))
    done = set()
    for cid, op, param, args, want in passing:
        if op in done or op.endswith('check') or (op.endswith('.verify') and want != '1'):
            continue
        kv = [a.split('=', 1) for a in args.split(',') if a]
        # Change an input the output always depends on: for decapsulation that is the ciphertext,
        # because a changed dk can leave an implicit-rejection key J(z||c) unchanged.
        prefer = {'mlkem.decaps': 'c', 'mlkem.encaps': 'm'}.get(op, 'sig' if op.endswith('.verify') else None)
        hexargs = [k for k, v in kv if v and all(ch in '0123456789abcdefABCDEF' for ch in v)]
        target = prefer if prefer in hexargs else (hexargs[0] if hexargs else None)
        if target is None:
            continue
        kv = [(k, flip_hex(v) if k == target else v) for k, v in kv]
        print('\t'.join([f'{cid}/neg-input-{target}', op, param, ','.join(f'{k}={v}' for k, v in kv), want]))
        done.add(op)


def main():
    mode, cases_path, results_path = sys.argv[1:4]
    cases, results = load(cases_path, results_path)
    if mode == 'check':
        known_path = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] else None
        known = frozenset(l.split()[0] for l in open(known_path) if l.strip()) if known_path else frozenset()
        return check(cases, results, known)
    negatives(cases, results)
    return 0


if __name__ == '__main__':
    sys.exit(main())
