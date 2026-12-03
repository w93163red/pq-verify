# Differential test driver

Internal documentation for the pq-verify skill. `run.sh` feeds a harness every NIST ACVP vector
for a scheme plus cases made by the validated oracles, compares each answer with the expected
value, and then runs negative controls. `HARNESS.md` defines the harness protocol.

```
TARGET_SRC=<repo> TARGET_PIN=<sha> BUILD='<build the harness>' ADAPTER='<run the harness>' \
DIFFTEST_BUILD=<repo>/.pq-verify/work/difftest-<scheme> difftest/run.sh <scheme> [--param P ...] [--random N]
```

- `cases.py` writes the cases (`<run dir>/cases.tsv`: id, op, param, args, expect).
- The harness gets columns 2 to 4 on stdin; its answers go to `<run dir>/results.txt`.
- `compare.py check` writes `<run dir>/report.txt`, one PASS, FAIL or SKIP line per case, then
  per-op totals. `compare.py negatives` builds the negative controls.
- `<run dir>/run.out` is the full log. It starts with the ACVP-Server commit and the target.
- `TARGET_COPY=<dir>` replaces `TARGET_SRC` and `TARGET_PIN` for a planted-bug copy.
- `EXTRA_CASES=<file>` appends hand-made cases (same TSV format, `#` lines ignored).
  `KNOWN_FAILS=<file>` lists case ids that are confirmed findings: they print KNOWN instead of
  FAIL, and NOW-PASSES once the library passes them. `ONLY_EXTRA=1` runs the hand-made cases
  alone, for a quick loop while you build them.
- `run.sh` deletes its output directory at the start. Keep hand-made cases and known-fails
  files outside it, and give each run (normal, planted bug) its own `DIFFTEST_BUILD`.

## Harness examples

Each example wraps a known implementation, so it runs before any change. Use the one closest
to the repository's language as the starting point for `.pq-verify/harness/`.

| Example | Wraps | Covers |
|---|---|---|
| `adapters/python/adapter.py` | the bundled oracles | SLH-DSA, LMS, HSS, XMSS |
| `adapters/c-openssl/adapter.c` | OpenSSL 3.5 libcrypto (`cc -O2 -o adapter adapter.c -lcrypto`) | ML-KEM, ML-DSA, SLH-DSA (pure and internal; no pre-hash) |
| `adapters/go-stdlib/main.go` | Go 1.27 crypto/mlkem, crypto/mldsa (`GOTOOLCHAIN=local go build -o adapter .`) | ML-KEM-768/1024 encapsulation and ek check, ML-DSA external verify |

`selftest.sh` in the skill directory builds and runs all three when the compilers are present.

## Where the expected values come from

| Scheme | ACVP vectors | Oracle-made cases (`--random N`) |
|---|---|---|
| ML-KEM | keyGen, encaps, decaps (valid and modified ciphertexts), ek and dk checks, for 512, 768 and 1024 | none |
| ML-DSA | keyGen, sigGen and sigVer for the internal, external pure and external pre-hash interfaces (external-mu groups are left out), for 44, 65 and 87 | none |
| SLH-DSA | every keyGen, sigGen and sigVer group, all 12 parameter sets | random keys, messages and contexts on the `f` sets, with mutated signatures |
| LMS / HSS | keyGen, sigGen, sigVer (SHA-256/192 only, H5 and H10, W1 and W2) | single-tree LMS for SHA-256 and SHAKE at n = 24 and 32, and two-level HSS, with mutations |
| XMSS | none exist | XMSS^MT 20/4 sets for SHA2 and SHAKE256 at n = 24 and 32, with mutations |

What this does not cover, and what to do about it:

- ACVP SLH-DSA sigVer has no valid (expected true) pre-hash signature for some hash functions
  (SHA3-224 and SHAKE-128 at the pinned commit). The oracle-made cases (`--random 1` or more)
  add a valid pre-hash signature for every one of the 12 hash functions.

- ML-KEM and ML-DSA cases come from ACVP only. ACVP does not reach every edge. It has no
  ML-DSA signature with ||z|| exactly at its bound, no empty-message sigVer, and its invalid
  encapsulation keys put the bad coefficient at a fixed position. Build such inputs by hand,
  and take the expected value from the cryptol-specs model (`acvp/mlkem-cryptol/`,
  `acvp/mldsa-cryptol/`), which this repository validated against ACVP. The screening
  checklists name the inputs worth building.
- Malformed inputs (wrong lengths, out-of-range indices, bad typecodes or OIDs) are only
  partly covered by the mutations. Use the oracle CLIs (`oracles/*/`) for their expected
  verdicts, and add the cases to a copy of `<run dir>/cases.tsv` by hand or in a copy of `cases.py`.
- Larger LMS and XMSS trees (H15 to H25) are not generated, because Python keygen is slow
  there. The code path differs only in a loop bound.

## Negative controls

After the cases, `run.sh` reruns some of them with a deliberate change, and each must FAIL.

- neg-expect. A passing case with its expected value changed. This shows the comparison works.
- neg-input, one per op. A passing case of that op with one input changed (the signature for a
  verify case, the first hex argument otherwise) and the old expected value kept. This shows
  each op of the harness really calls the library. A harness that echoes fixed answers fails
  here.
