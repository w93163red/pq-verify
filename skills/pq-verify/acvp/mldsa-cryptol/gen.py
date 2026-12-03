import json, os, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
J = os.path.join((os.environ.get('PQ_VERIFY_SOURCES') or os.path.join((os.environ.get('PQ_VERIFY_CACHE') or os.path.expanduser('~/.cache/pq-verify')), 'sources')), "ACVP-Server/gen-val/json-files")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests")
INST = "Primitive::Asymmetric::Signature::ML_DSA::Instantiations::ML_DSA_87"
HDR = f"module T where\nimport {INST} as D\nimport submodule D::TestAPI as R\n"

def load(kind):
    p = json.load(open(f"{J}/ML-DSA-{kind}-FIPS204/prompt.json"))
    e = json.load(open(f"{J}/ML-DSA-{kind}-FIPS204/expectedResults.json"))
    ex = {(g["tgId"], t["tcId"]): t for g in e["testGroups"] for t in g["tests"]}
    for g in p["testGroups"]:
        if g["parameterSet"] == "ML-DSA-87":
            for t in g["tests"]:
                yield g, t, ex[(g["tgId"], t["tcId"])]

def bits(h):
    return "(zero : [0])" if not h else f"(0x{h} : [{4*len(h)}])"

def byts(h):
    return f"([] : [0][8])" if not h else f"(split (0x{h} : [{4*len(h)}]) : [{len(h)//2}][8])"

def case_opt(expr, cond):
    return f"case {expr} of\n    None -> False\n    Some s -> {cond}"

manifest, unexpressible = [], {}

def emit(group, tc, body):
    d = os.path.join(OUT, group); os.makedirs(d, exist_ok=True)
    open(f"{d}/tc{tc}.cry", "w").write(HDR + body)
    manifest.append(f"{group}\t{tc}\t{group}/tc{tc}.cry")

def skip(group, n=1):
    unexpressible[group] = unexpressible.get(group, 0) + n

for g, t, r in load("keyGen"):
    emit("keyGen", t["tcId"], f"result : Bool\nresult = R::KeyGen_internal {byts(t['seed'])} == ({byts(r['pk'])}, {byts(r['sk'])})\n")
    if "negControl" not in {m.split("\t")[0] for m in manifest}:
        bad = ("1" if r["pk"][0] != "1" else "2") + r["pk"][1:]
        emit("negControl", t["tcId"], f"result : Bool\nresult = R::KeyGen_internal {byts(t['seed'])} == ({byts(bad)}, {byts(r['sk'])})\n")

for g, t, r in load("sigGen"):
    det = g["deterministic"]; iface = g["signatureInterface"]
    rnd = "zero" if det else byts(t["rnd"])
    kind = "det" if det else "hedged"
    sig = byts(r["signature"])
    if iface == "external" and g["preHash"] == "pure":
        emit(f"sigGen_external_pure_{kind}", t["tcId"],
             f"result : Bool\nresult = {case_opt(f'D::Sign {byts(t['sk'])} {bits(t['message'])} {byts(t['context'])} (Some {rnd})', f's == {sig}')}\n")
    elif iface == "internal" and not g["externalMu"]:
        emit(f"sigGen_internal_{kind}", t["tcId"],
             f"result : Bool\nresult = R::Sign_internal {byts(t['sk'])} {bits(t['message'])} {rnd} == {sig}\n")
    elif iface == "external":
        skip(f"sigGen_external_preHash_{kind}")
    else:
        skip(f"sigGen_internal_externalMu_{kind}")

for g, t, r in load("sigVer"):
    iface = g["signatureInterface"]; exp = "True" if r["testPassed"] in (True, "True", "true") else "False"
    pk, sg = byts(t["pk"]), byts(t["signature"])
    if iface == "external" and g["preHash"] == "pure":
        emit("sigVer_external_pure", t["tcId"],
             f"result : Bool\nresult = {case_opt(f'D::Verify {pk} {bits(t['message'])} {sg} {byts(t['context'])}', f's == {exp}')}\n")
    elif iface == "internal" and not g["externalMu"]:
        emit("sigVer_internal", t["tcId"],
             f"result : Bool\nresult = R::Verify_internal {pk} {bits(t['message'])} {sg} == {exp}\n")
    elif iface == "external":
        skip("sigVer_external_preHash")
    else:
        skip("sigVer_internal_externalMu")

open(os.path.join(OUT, "manifest.tsv"), "w").write("\n".join(manifest) + "\n")
json.dump(unexpressible, open(os.path.join(OUT, "unexpressible.json"), "w"), indent=1)
print(len(manifest), "tests;", "unexpressible:", unexpressible)
