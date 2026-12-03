# ACVP harnesses

NIST's ACVP vectors (usnistgov/ACVP-Server, `gen-val/json-files`) are the external authority
every oracle and spec here is checked against first. They are not vendored. Fetch them at the
pinned commit:

```
python3 -I fetch/sources.py ACVP-Server
```

## Loaders

`acvp_slh.py` and `acvp_lms.py` print the cases of one ACVP test type as JSON lines, with the
prompt, the expected result and the group fields merged. Filters select groups.

```
python3 -I acvp/acvp_slh.py ~/.cache/pq-verify/sources/ACVP-Server sigVer parameterSet=SLH-DSA-SHA2-128f preHash=pure
python3 -I acvp/acvp_lms.py ~/.cache/pq-verify/sources/ACVP-Server sigGen --rev SP800-208 lmsMode=LMS_SHA256_M24_H5
```

`difftest/cases.py` turns the vectors of all four algorithms into differential-test
cases.

## Validating the Cryptol specs

The ML-KEM and ML-DSA references are the
[cryptol-specs](https://github.com/GaloisInc/cryptol-specs) models. They are checked before
they are used as a reference. These need `cryptol` (bundled with SAW; set `SAW_BIN`) and
`python3 -I fetch/sources.py ACVP-Server cryptol-specs`.

- `mlkem-cryptol/run.sh [JOBS]`. All ACVP ML-KEM-1024 vectors (keyGen, encaps, decaps, both key
  checks; 80 cases, about 4 minutes on 8 jobs). Then `Restate.cry`, an independent transcription
  of FIPS 203 Algorithms 9 to 12, is proved equal to the spec with z3. Then two negative
  controls: a mutated restatement (wrong zeta index) and a vector with one flipped nibble must
  both be caught. The last line is `ALL PASS`.
- `mldsa-cryptol/run.sh [JOBS]`. Every ACVP ML-DSA-87 vector the spec API can express (keyGen,
  sigGen and sigVer for the internal and the external pure interface; pre-hash and external-mu
  cases are counted and listed as not expressible), plus a negative control (a keyGen vector
  with one changed pk digit must evaluate to False). The full run takes over an hour on 8 jobs;
  `ONLY=keyGen,negControl` runs only those groups.
- `mldsa-cryptol/plainspec/run.sh [JOBS]`. The ACVP ML-DSA-87 keyGen vectors against the plain
  `Specification.cry` (through `extra/Spec87.cry`), not the optimized one, plus a negative
  control.

`cryptol_eval.py` evaluates the cryptol-specs model of ML-KEM-512/768/1024 or ML-DSA-44/65/87 on
one crafted input and prints the answer in the harness format (`--selftest` first reproduces an
ACVP vector per parameter set). The skill uses it for hand-made cases.

Generated files go to `$PQ_VERIFY_WORK` (default `~/.cache/pq-verify/work`) and are rewritten on every run.
