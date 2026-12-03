"""Print NIST ACVP SLH-DSA test cases as JSON lines, prompt and expected result merged.

usage: python3 -I acvp_slh.py <ACVP-Server checkout> keyGen|sigGen|sigVer [key=value ...]
Filters match group fields, for example parameterSet=SLH-DSA-SHA2-128f
signatureInterface=external preHash=pure deterministic=True.
Each line holds the group fields (tgId, parameterSet, ...) and the test fields
(tcId, sk, pk, message, context, hashAlg, additionalRandomness, signature, testPassed, ...).
"""
import json
import subprocess
import sys

repo, kind, *filters = sys.argv[1:]
want = dict(f.split('=', 1) for f in filters)


def load(name):
    path = f'HEAD:gen-val/json-files/SLH-DSA-{kind}-FIPS205/{name}.json'
    return json.loads(subprocess.run(['git', '-C', repo, 'show', path],
                                     check=True, capture_output=True).stdout)


expected = {(g['tgId'], t['tcId']): t
            for g in load('expectedResults')['testGroups'] for t in g['tests']}
for g in load('prompt')['testGroups']:
    head = {k: v for k, v in g.items() if k != 'tests'}
    if any(str(head.get(k)) != v for k, v in want.items()):
        continue
    for t in g['tests']:
        print(json.dumps({**head, **t, **expected[(g['tgId'], t['tcId'])]}))
