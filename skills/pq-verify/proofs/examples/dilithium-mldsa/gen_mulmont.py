"""Writes build/mulmont_<k>.saw: one mulMontOk proof per multiplication
constant of ntt and invntt_tomont, split into SHARDS files. The constants are
written as literals; each file checks them against Model.cry's zetasC and
Layered.cry's zetaZ before using them."""
import sys

Q = 8380417
SHARDS = int(sys.argv[1]) if len(sys.argv) > 1 else 4


def brv8(m):
    return int(f"{m:08b}"[::-1], 2)


def centered(x):
    x %= Q
    return x - Q if x > (Q - 1) // 2 else x


R = pow(2, 32, Q)
lines = []
for m in range(1, 256):
    s = pow(1753, brv8(m), Q)
    c = centered(s * R)
    lines.append(f"mulmont_ntt {{{{ {m} : [8] }}}} {{{{ {c} : [32] }}}} {{{{ {s} : Z Q }}}};")
    lines.append(f"mulmont_inv {{{{ {m} : [8] }}}} {{{{ {-c} : [32] }}}} {{{{ {(-s) % Q} : Z Q }}}};")
f_scale = 41978 * pow(R, -1, Q) % Q
lines.append(f"prove_print w4 {{{{ fScale == ({f_scale} : Z Q) }}}};")
lines.append(f"mulmont {{{{ 41978 : [32] }}}} {{{{ {f_scale} : Z Q }}}};")

for k in range(SHARDS):
    part = lines[k::SHARDS]
    with open(f"build/a27_mulmont_{k}.saw", "w") as out:
        out.write('include "../a27_mont.saw";\n')
        out.write("\n".join(part) + "\n")
        out.write(f'print "mulmont shard {k}: {len(part)} steps proved";\n')
