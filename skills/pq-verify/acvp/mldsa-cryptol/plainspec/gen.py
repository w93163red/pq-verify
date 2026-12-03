"""ACVP ML-DSA-87 keyGen vectors as Cryptol tests against the plain Specification.cry (via extra/Spec87.cry).

usage: python3 -I gen.py OUTDIR
Writes OUTDIR/K<tcId>/T.cry for each vector, and OUTDIR/NEG/T.cry: the first vector with
one hex digit of the expected pk changed, which must evaluate to False.
"""
import json, os, sys

OUT = sys.argv[1]
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
J = os.path.join((os.environ.get('PQ_VERIFY_SOURCES') or os.path.join((os.environ.get('PQ_VERIFY_CACHE') or os.path.expanduser('~/.cache/pq-verify')), 'sources')), "ACVP-Server/gen-val/json-files")


def byts(h):
    return f"(split (0x{h} : [{4 * len(h)}]) : [{len(h) // 2}][8])"


def write(name, seed, pk, sk):
    os.makedirs(f"{OUT}/{name}", exist_ok=True)
    open(f"{OUT}/{name}/T.cry", "w").write(
        f"module T where\nimport Spec87 as S\nresult : Bool\n"
        f"result = S::KeyGen_internal {byts(seed)} == ({byts(pk)}, {byts(sk)})\n")


p = json.load(open(f"{J}/ML-DSA-keyGen-FIPS204/prompt.json"))
e = json.load(open(f"{J}/ML-DSA-keyGen-FIPS204/expectedResults.json"))
ex = {(g["tgId"], t["tcId"]): t for g in e["testGroups"] for t in g["tests"]}
cases = [(t, ex[(g["tgId"], t["tcId"])]) for g in p["testGroups"] if g["parameterSet"] == "ML-DSA-87" for t in g["tests"]]
for t, r in cases:
    write(f"K{t['tcId']}", t["seed"], r["pk"], r["sk"])
t, r = cases[0]
write("NEG", t["seed"], ("1" if r["pk"][0] != "1" else "2") + r["pk"][1:], r["sk"])
print(len(cases), "vectors + NEG")
