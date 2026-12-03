# Proving your implementation with SAW + Cryptol

This directory shows how to prove that functions of your own ML-KEM or ML-DSA implementation
compute exactly what the [cryptol-specs](https://github.com/GaloisInc/cryptol-specs) model of
FIPS 203 or FIPS 204 computes, for every input. It is optional. Do it after the differential
test passes, for the layers you most need to trust.

| Path | What it is |
|---|---|
| [RECIPE.md](RECIPE.md) | The how-to: steps, setup, and the numbered traps that each cost a debugging round. |
| [template/](template/) | A skeleton to copy: `reduce.c` (stand-in code), `Bridge.cry` (representation to `Z q`), `template.saw` (a leaf proof and an override), `run.sh` (build, prove, and show a mutant fail). |
| [examples/openssl-mlkem/](examples/openssl-mlkem/) | OpenSSL's portable ML-KEM-1024 C code, from reduction through K-PKE. |
| [examples/dilithium-mldsa/](examples/dilithium-mldsa/) | pq-crystals/dilithium `ref/` ML-DSA-87: arithmetic, rounding, packing and samplers. |

Neither example found a mismatch with the spec. Their READMEs list what is proved, what is
assumed, and what is not covered.

## Requirements

- SAW 1.6 with its bundled Cryptol and solvers (the `saw-1.6-ubuntu-24.04-X64-with-solvers`
  release tarball from GaloisInc/saw-script). Set `SAW_BIN` to its `bin/` directory.
- clang in a version SAW supports (the examples used clang 21). A JDK 17 or 21 for Java code.
- For the examples: `python3 -I fetch/sources.py openssl dilithium cryptol-specs`. Run each
  example and the template from a copy outside the skill directory, with `PQ_VERIFY_HOME` set
  to the skill directory; the scripts write generated files next to themselves.

`proofs/template/run.sh` takes about 20 seconds. The OpenSSL example takes one to two hours
with mutants, and the dilithium example about 40 minutes for the proofs plus its mutant run.
Each `run.sh` takes `JOBS` to cap parallel SAW and Cryptol processes. Stop a run by the PIDs
you started, never by name pattern.
