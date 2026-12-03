"""Print NIST ACVP LMS test cases as JSON lines, prompt and expected result merged.

usage: python3 -I acvp_lms.py <ACVP-Server checkout> keyGen|sigGen|sigVer [--rev 1.0|SP800-208] [key=value ...]
--rev defaults to 1.0. keyGen exists only for 1.0.
Filters match group fields, for example lmsMode=LMS_SHA256_M24_H5
lmOtsMode=LMOTS_SHA256_N24_W1.
Each line holds the group fields (tgId, testType, lmsMode, lmOtsMode, publicKey for
sigGen and sigVer) and the test fields (tcId, seed, i, message, messageLength,
signature, publicKey for keyGen, testPassed, and reason from internalProjection).
ACVP has no XMSS vectors.
"""
import json
import subprocess
import sys

args = sys.argv[1:]
rev = '1.0'
if '--rev' in args:
    at = args.index('--rev')
    rev = args[at + 1]
    del args[at:at + 2]
repo, kind, *filters = args
want = dict(f.split('=', 1) for f in filters)


def load(name):
    path = f'HEAD:gen-val/json-files/LMS-{kind}-{rev}/{name}.json'
    return json.loads(subprocess.run(['git', '-C', repo, 'show', path],
                                     check=True, capture_output=True).stdout)


def by_case(doc):
    groups = {int(g['tgId']): {k: v for k, v in g.items() if k != 'tests'}
              for g in doc['testGroups']}
    tests = {(int(g['tgId']), int(t['tcId'])): t
             for g in doc['testGroups'] for t in g['tests']}
    return groups, tests


exp_groups, exp_tests = by_case(load('expectedResults'))
proj_groups, proj_tests = by_case(load('internalProjection'))
for g in load('prompt')['testGroups']:
    gid = g['tgId']
    head = {**proj_groups[gid], **exp_groups[gid],
            **{k: v for k, v in g.items() if k != 'tests'}}
    if any(str(head.get(k)) != v for k, v in want.items()):
        continue
    for t in g['tests']:
        key = (gid, int(t['tcId']))
        print(json.dumps({**head, **proj_tests[key], **t, **exp_tests[key]}))
