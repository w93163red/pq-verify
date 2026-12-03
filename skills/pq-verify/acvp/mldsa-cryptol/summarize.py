import os, glob, json, collections, sys
D = os.path.dirname(os.path.abspath(__file__))
agg = collections.defaultdict(lambda: [0, 0, 0, 0.0]); fails = []
for f in sorted(glob.glob(f"{D}/results/*.res")):
    name = os.path.basename(f)[:-4]; grp, tc = name.rsplit("_", 1)
    r, s = open(f).read().split(); a = agg[grp]
    if grp == "negControl":  # a keyGen vector with one pk hex digit changed: must be False
        r = {"False": "True", "True": "False"}.get(r, r)
    a[{"True": 0, "False": 1}.get(r, 2)] += 1; a[3] += int(s)
    if r != "True": fails.append(f"{grp} tcId={tc} -> {r}")
tot = [0, 0, 0]
print(f"{'group':34} {'pass':>5} {'fail':>5} {'error':>5} {'cpu_min':>8}")
for g, a in sorted(agg.items()):
    print(f"{g:34} {a[0]:5} {a[1]:5} {a[2]:5} {a[3]/60:8.1f}")
    for i in range(3): tot[i] += a[i]
print(f"{'TOTAL':34} {tot[0]:5} {tot[1]:5} {tot[2]:5}")
for f in fails: print("FAIL", f)
u = json.load(open(f"{D}/tests/unexpressible.json"))
print("not expressible by spec API (not run):", sum(u.values()), u)
sys.exit(1 if fails else 0)
