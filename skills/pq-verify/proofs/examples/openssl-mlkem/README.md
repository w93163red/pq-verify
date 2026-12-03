# OpenSSL ML-KEM-1024 (SAW + Cryptol)

Proves parts of [openssl/openssl](https://github.com/openssl/openssl) at commit
[`3f11738c2ae8`](https://github.com/openssl/openssl/tree/3f11738c2ae80e0c820e778e2db01f79f2d92f2a) equal to the
cryptol-specs model of FIPS 203.
Code: C, portable generic backend. Coverage: through K-PKE. No proof here found a mismatch with the spec.

## Run

Run a copy, so the skill directory stays unchanged (paths relative to the pq-verify skill
directory):

```
python3 -I fetch/sources.py openssl cryptol-specs
cp -r proofs/examples/openssl-mlkem <work>/openssl-mlkem
PQ_VERIFY_HOME=$PWD <work>/openssl-mlkem/run.sh       # the proofs
PQ_VERIFY_HOME=$PWD <work>/openssl-mlkem/mutants.sh   # each proof must fail on a deliberate break
```

`OPENSSL_SRC` points the scripts at another checkout of the same commit. `SAW_BIN` names the
directory with `saw`, `cryptol` and the solvers. `run.sh` prints the commit and tool versions,
and its header lists every step. File names carry the prefix `a1_` so that a process
listing shows which example a running `saw` belongs to.

## Proved

- `reduce_once`, `reduce`, NTT and inverse NTT, base multiplication and the rank-4 inner product.
- Compress and decompress, byte encode and decode for d = 1, 5, 11, 12, and the decode-12 modulus check.
- PRF and CBD sampling, matrix expansion.
- K-PKE Decrypt (`decrypt_cpa`), Encrypt (`encrypt_cpa`) and KeyGen inside `genkey`.

## Assumed

- SHA-3 and SHAKE are trusted and replaced by the spec's hash functions.
- The contract of the rejection sampler `sample_scalar` is assumed (supported by lemmas and tests), and matrix expansion needs the precondition that every entry fills within the squeezed blocks.

## Not covered

- `encap`, `decap` and the `parse_*` top level.
- `hash_h_pubkey` with `pubenc == NULL`.
- `cbd_3` (ML-KEM-512 only).
- The AVX2, PPC and s390x paths.

See [../../RECIPE.md](../../RECIPE.md) for the method and the traps these scripts work around.
