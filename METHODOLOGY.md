# Method

This is the method behind the tools in this repository. It was used to check many independent
implementations of the final NIST post-quantum standards: ML-KEM (FIPS 203), ML-DSA
(FIPS 204), SLH-DSA (FIPS 205), and the stateful hash-based signatures LMS/HSS (RFC 8554) and
XMSS/XMSS^MT (RFC 8391) as SP 800-208 profiles them. The same steps work for one
implementation, yours. The `pq-verify` skill runs these steps on your repository.

## Overview

```mermaid
flowchart TD
  A[Find targets<br/>merge copies of the same code, set aside implementations that already have a functional-correctness proof] --> B[Pin versions<br/>sparse clone, one commit SHA per target]
  B --> C[Validate the reference<br/>ACVP vectors, an independent restatement proved equal, negative controls]
  C --> D[Formal equivalence proofs<br/>SAW + Cryptol, bottom up, mutants show each proof can fail]
  D -->|costly per target| E[Screen<br/>read the code against the spec change appendices and every shall input check, record file:line]
  E --> F[Confirm<br/>build from a pinned copy, differential test with ACVP vectors and validated oracles, a concrete counterexample]
  F --> G[Rerun independently<br/>record a result only when a clean rerun agrees]
  G --> H{Widen}
  H -->|more libraries, languages, package registries| E
  H -->|other final schemes: SLH-DSA, LMS/HSS, XMSS| C
```

## Stages

### 1. Find the targets

- Look for implementations with source code, first the well-known libraries, then by API name,
  by package registry (crates.io, PyPI, npm, Maven Central, NuGet, pub.dev, Packagist,
  RubyGems, pkg.go.dev), on other hosting sites, and in embedded projects and less common
  languages.
- Set aside implementations that already have a functional-correctness proof for the parameter
  set (the code is proved equal to the spec). Use them as references instead. A proof of memory
  safety, type safety or constant time alone does not count. Search published proofs (papers,
  proof repositories, vendor statements) and look for proof files in the target's tree.
- Merge copies of the same code, based on what the repository states (copyright headers,
  import scripts, directory names). Check for undeclared copies with a winnowing similarity
  check, calibrated with positive and negative controls. The `multi-repo-source-survey` skill
  describes this.

### 2. Pin versions

- Fetch with manifest-driven sparse partial clones (`skills/pq-verify/fetch/sources.py`), and count the files
  that were really checked out.
- Tie every result to one commit SHA.

### 3. Validate the reference first

A test is only as good as its expected values, so the reference is checked before it is used.

- ML-KEM-1024. The cryptol-specs model passes every ACVP vector. FIPS 203 Algorithms 9 to 12
  were also transcribed independently and proved equal to the model
  (`skills/pq-verify/acvp/mlkem-cryptol/`).
- ML-DSA-87. The cryptol-specs model passes every ACVP vector its API can express
  (`skills/pq-verify/acvp/mldsa-cryptol/`).
- SLH-DSA, LMS/HSS and XMSS. Reference implementations written from the spec text pass every
  ACVP vector, or for XMSS (which has no vectors) the spec tables and a cross-check with the
  RFC 8391 reference code, before they are used as oracles (`skills/pq-verify/oracles/`).
- Every validation includes a negative control that must fail.
- This step can find defects in the reference itself. Checking a reference against ACVP is
  never wasted work.

### 4. Formal equivalence proofs

- SAW (`llvm_verify` for C and C++, `jvm_verify` for Java) with the cryptol-specs models proves
  the arithmetic and codec layers equal to the spec: NTT, inverse NTT, base multiplication,
  reduction, compression, byte codecs, sampling, and in several cases K-PKE and the ML-KEM top
  level. `skills/pq-verify/proofs/` has a template and two worked examples (OpenSSL ML-KEM, pq-crystals ML-DSA).
- Every proof is shown able to fail with mutants.
- On the well-known libraries proved this way, the proofs found no mismatch with the spec. Proofs are costly. They suit
  certifying one implementation, not searching many targets for defects.

### 5. Screen and confirm (the main way to find problems)

- Screen. The checklists in `skills/pq-verify/checklists/` come from the spec change appendices (FIPS 203
  Appendix C, FIPS 204 Appendix D, FIPS 205's differences from SPHINCS+, SP 800-208's
  profiles of the RFCs) and from every "shall" input check in the specs. Reading the code
  against them, record each value with its file:line.
- Confirm. Test each suspect with a differential test (`skills/pq-verify/difftest/`). Build from a
  `git archive` copy of the pinned commit. Where a toolchain is not installed, use a Docker
  image pinned by digest. Take expected values from the spec text, the NIST ACVP vectors, or a
  validated oracle. Every confirmed problem has a concrete counterexample.
- Rerun. A second, independent rerun from a clean copy must agree before a result is recorded.

### 6. Widen the scope

- The algorithms widened from ML-KEM and ML-DSA to the other final schemes: SLH-DSA (FIPS 205)
  and LMS/HSS and XMSS (SP 800-208, RFC 8554, RFC 8391).
- FN-DSA and HQC were left out because their standards are not final. Classic McEliece and
  FrodoKEM were left out because their specifications are in paid ISO standards.

## Validity measures

- Every result is tied to a commit SHA. Docker images are pinned by digest.
- The reference is validated against an external authority (the ACVP vectors) before it is
  used as an oracle.
- Every proof and every test has a negative control or mutant that shows it can fail.
- Every result is confirmed by an independent rerun from a clean copy.
- The change of method is itself a finding. Formal proofs on well-known libraries found no
  mismatch. Screening plus differential testing then confirmed problems in the long tail of
  less-reviewed implementations.

## Tools and how they fit

- **multi-repo-source-survey** (skill). Find candidates (APIs, registries, hosting sites,
  languages), fetch with manifest-driven sparse clones, count what was checked out, check
  provenance with winnowing and controls, screen for version drift and input checks.
- **saw-cryptol-verification** (skill, plus `skills/pq-verify/proofs/RECIPE.md`). Install SAW and solvers,
  import spec names, build bitcode (`-O1 -fno-inline`) or set up the JVM, write the bridge
  between the implementation's representation and the spec's `Z q`, take the implementation's
  own invariants as preconditions, prove bottom up with overrides, show each proof can fail
  with mutants. Validate the spec with vectors first.
- **pq-verify** (skill). The end-to-end check of one repository's implementation.
