# pq-crystals/dilithium (reference code) ML-DSA-87 (SAW + Cryptol)

Proves parts of [pq-crystals/dilithium](https://github.com/pq-crystals/dilithium) at commit
[`d35ba3fe5449`](https://github.com/pq-crystals/dilithium/tree/d35ba3fe5449bee3e6d43e1f296c3ca818bd36be) equal to the
cryptol-specs model of FIPS 204.
Code: C, `ref/` with `DILITHIUM_MODE=5`. Coverage: arithmetic, rounding, packing and most sampling. No proof here found a mismatch with the spec.

## Run

Run a copy, so the skill directory stays unchanged (paths relative to the pq-verify skill
directory):

```
python3 -I fetch/sources.py dilithium cryptol-specs
cp -r proofs/examples/dilithium-mldsa <work>/dilithium-mldsa
PQ_VERIFY_HOME=$PWD <work>/dilithium-mldsa/run.sh       # the proofs
PQ_VERIFY_HOME=$PWD <work>/dilithium-mldsa/mutants.sh   # each proof must fail on a deliberate break
```

`DILITHIUM_SRC` points the scripts at another checkout of the same commit. `SAW_BIN` names the
directory with `saw`, `cryptol` and the solvers. `run.sh` prints the commit and tool versions,
and its header lists every step. File names carry the prefix `a27_` so that a process
listing shows which example a running `saw` belongs to.

## Proved

- Montgomery reduction, `reduce32`, `caddq`, `freeze`.
- NTT and `invntt_tomont` (through a pass-by-pass restatement of FIPS 204 Algorithms 41 and 42, proved equal to cryptol-specs).
- `power2round`, `decompose`, `use_hint`, and `make_hint` under the conditions `sign.c` guarantees.
- The polynomial packers and decoders, and the public- and secret-key encoders and decoders.
- Pointwise multiplication and accumulation.
- Matrix and vector expansion and the uniform samplers, relative to the assumptions below.

## Assumed

- SHAKE is trusted.
- The full-length contracts of `rej_uniform` and `rej_eta` are assumed.
- `poly_challenge` (SampleInBall) and `pack_sig` are tested on concrete inputs, not proved.

## Not covered

- `unpack_sig` (HintBitUnpack) did not finish.
- The `sign.c` top level (KeyGen, Sign, Verify).
- The `avx2/` path.

See [../../RECIPE.md](../../RECIPE.md) for the method and the traps these scripts work around.
