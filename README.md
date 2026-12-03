# pq-verify

An agent skill that checks whether your repository's post-quantum implementation follows
its standard:

- ML-KEM (FIPS 203)
- ML-DSA (FIPS 204)
- SLH-DSA (FIPS 205)
- LMS/HSS (RFC 8554) and XMSS/XMSS^MT (RFC 8391), as profiled by SP 800-208

It is a plain `SKILL.md` skill with bundled scripts, so it works with any coding agent that
loads skills from a folder. You open your agent in your own repository and run the skill. The
agent finds what you
implement, writes and runs the tests itself, and hands you a report with concrete
counterexamples. You do not write a harness or pick test vectors.

## Install

Copy the skill folder to the directory your agent loads skills from:

```
git clone https://github.com/w93163red/pq-verify
cp -r pq-verify/skills/pq-verify <your agent's skills directory>/
```

Copy `skills/saw-cryptol-verification` too if you want the optional SAW proofs.

This repository is also a plugin marketplace, so agents that install plugins from a Git
marketplace can add `w93163red/pq-verify` and install the plugin `pq-verify@pq-verify`.

| Agent | Skills directory | Plugin install |
|---|---|---|
| Claude Code | `~/.claude/skills/` | `/plugin marketplace add w93163red/pq-verify`, then `/plugin install pq-verify@pq-verify` |
| Codex | `~/.agents/skills/` | `codex plugin marketplace add w93163red/pq-verify`, then `codex plugin add pq-verify@pq-verify` |

## Use

In your repository, start your agent and invoke the `pq-verify` skill the way your agent invokes
skills (for example `/pq-verify` in Claude Code, `$pq-verify` in Codex). A plain request works
too, for example "check whether my ML-KEM follows FIPS 203". The agent then:

1. Finds the schemes, parameter sets and public API entry points from your code, and records
   the commit. It asks only what it cannot see.
2. Fetches the pinned NIST ACVP vectors and validates its bundled reference oracles. If a
   validation fails, it stops.
3. Screens your code against the checklist for each scheme, as a table of check, file:line and
   verdict.
4. Writes a test harness in your language against your real API, in `.pq-verify/harness/`.
   It never modifies your code.
5. Runs the differential test from a clean `git archive` copy of the recorded commit: every ACVP
   vector, oracle-made random cases, and negative controls that must fail. Every failure
   comes with the concrete input and output.
6. Plants a bug in a scratch copy, shows the test catches it, and deletes the copy.
7. Writes `.pq-verify/REPORT.md`.
8. Leaves a `verify-<scheme>-conformance` skill in your repository (in `.agents/skills/` and
   `.claude/skills/`, the two project skill directories agents commonly read), so the next agent
   can rerun the check after a change. `.pq-verify/rerun.sh` does the same without an agent.
9. Optionally, after asking, proves the NTT and codec layers of C or Java ML-KEM and ML-DSA code
   with SAW + Cryptol.

It asks once before it first builds or runs your code. If a toolchain is missing, it asks
before it uses a Docker image, pinned by digest. Step 2 downloads the vectors once, so if your agent
runs commands in a sandbox without network access, it asks for network access for that step.

## What you get

- `.pq-verify/REPORT.md`. Each finding with the spec quote and section, the file:line, a minimal
  reproduction and the actual output next to the expected one, then the totals per operation,
  the screening table, and what was not covered.
- `.pq-verify/harness/`, `.pq-verify/screening.md`, `.pq-verify/runs/`, and `.pq-verify/rerun.sh`.
  Build output goes to `.pq-verify/work/`, which `.pq-verify/.gitignore` excludes.
- `.agents/skills/verify-<scheme>-conformance/SKILL.md` and the same file under `.claude/skills/`:
  the rerun command, the files and functions covered, and the commit the check was last confirmed at. Commit it with your code,
  so the next agent rechecks your changes.

## What it checks

| Scheme | Expected values come from |
|---|---|
| ML-KEM | ACVP keyGen, encaps, decaps (valid and modified ciphertexts), encapsulation- and decapsulation-key checks, for 512, 768 and 1024 |
| ML-DSA | ACVP keyGen, sigGen and sigVer for the internal, external pure and pre-hash interfaces, for 44, 65 and 87 |
| SLH-DSA | ACVP for all 12 parameter sets, plus random cases from a FIPS 205 oracle that passes every ACVP case |
| LMS / HSS | ACVP (SHA-256/192 sets), plus random LMS and two-level HSS cases from an RFC 8554 + SP 800-208 oracle |
| XMSS / XMSS^MT | random cases from an RFC 8391 + SP 800-208 oracle (ACVP has no XMSS vectors), cross-checked against the RFC reference code |

Every oracle is validated against ACVP or the spec tables before use, and every run includes
negative controls. The screening checklists cover the version markers and the "shall" input
checks of each standard, which vectors rarely reach.

## How it was tested

Fresh agents ran `/pq-verify` end to end on two small open-source implementations: a pure-Python
ML-KEM and a C SLH-DSA. In each case the agent wrote its own harness against the library's
public API, passed every ACVP vector the API could express, caught a bug planted in a scratch
copy, and left a rerun skill that passed on the unchanged code and failed on a separately planted
bug. Problems those runs found in the skill's own instructions were fixed.

## Issues found with this method

The method behind this skill (screening against the standard, then differential tests against
ACVP vectors and validated oracles) found the following issues. Each was reported to its
maintainers, who confirmed it.

| Project | Standard | Issue | Status |
|---|---|---|---|
| [wolfSSL](https://github.com/wolfSSL/wolfssl) | SP 800-208 (LMS) | LMOTS_SHAKE_N24_W1 checksum digits wrong when SHAKE256 LMS is built without SHA-256/192 | Fixed, [PR #12325](https://github.com/wolfSSL/wolfssl/pull/12325) |
| [go-cryptobin](https://github.com/deatil/go-cryptobin) | RFC 8554, RFC 8391 | HSS rejects RFC 8554 signatures; XMSS signature at the last index does not verify | Fixed, [145f804](https://github.com/deatil/go-cryptobin/commit/145f804563ee536419ee6c3478c7ae2894dd09bc) |
| [PQMagic](https://github.com/pqcrypto-cn/PQMagic) | FIPS 205 | Public sign/verify API omits the prefix 0x00 \|\| len(ctx) \|\| ctx | Fixed, [6e92df4](https://github.com/pqcrypto-cn/PQMagic/commit/6e92df46f7fcc4332e5be53f44a0ef53e49c493b) |
| [cryptopp-modern](https://github.com/cryptopp-modern/cryptopp-modern) | RFC 8554 | HSS verifier ignores the level count L in the public key | Fixed, [GHSA-6qf9-4jf4-4hpg](https://github.com/cryptopp-modern/cryptopp-modern/security/advisories/GHSA-6qf9-4jf4-4hpg) |
| [trailofbits/ml-dsa](https://github.com/trailofbits/ml-dsa) | FIPS 204 | Verify accepts signatures with \|\|z\|\|∞ = γ1 − β | Fixed, [v0.1.1](https://github.com/trailofbits/ml-dsa/releases/tag/v0.1.1) |
| [fips203-java](https://github.com/mimiclone/fips203-java) | FIPS 203 | Decapsulate accepts wrong-length ciphertexts; Encapsulate does not check the encapsulation key | Fixed, [PR #4](https://github.com/mimiclone/fips203-java/pull/4) |
| [pyhsslms](https://github.com/russhousley/pyhsslms) | RFC 8554 | LMS verify ignores the public key's LM-OTS typecode and accepts trailing bytes after the public key | Fixed, [PR #17](https://github.com/russhousley/pyhsslms/pull/17) |
| [PQnet](https://github.com/pdb0102/PQnet) | FIPS 203 | Decapsulate accepts wrong-length ciphertexts; Encapsulate does not do the modulus check | Fixed, [PR #10](https://github.com/pdb0102/PQnet/pull/10) |
| [libpqc-dyber](https://github.com/dyber-pqc/libpqc-dyber) | RFC 8554, RFC 8391 | LMS verification ignores the typecodes; XMSS-SHA2-10-256 differs from RFC 8391 | Fixed, [v0.3.2](https://github.com/dyber-pqc/libpqc-dyber/releases/tag/v0.3.2) |
| [ml_kem_ada](https://github.com/b-erdem/ml_kem_ada) | FIPS 203 | Implicit-rejection key does not depend on the ciphertext | Fixed, [PR #1](https://github.com/b-erdem/ml_kem_ada/pull/1) |
| [KarpelesLab/slhdsa](https://github.com/KarpelesLab/slhdsa) | FIPS 205 | Sign and Verify reject the empty message | Fixed, [9ac116d](https://github.com/KarpelesLab/slhdsa/commit/9ac116d2d0427c44797116b21d024c0f25e78cc1) |
| [cryptol-specs](https://github.com/GaloisInc/cryptol-specs) | RFC 8391 | XMSS spec rejects valid signatures at idx > 0 | Confirmed, [issue #371](https://github.com/GaloisInc/cryptol-specs/issues/371) |
| [formosa-xmss](https://github.com/formosa-crypto/formosa-xmss) | RFC 8391 | XMSS^MT signatures at idx ≥ 2^(h/d) do not verify | Confirmed, fix in [PR #32](https://github.com/formosa-crypto/formosa-xmss/pull/32) |

## What it does not cover

- Operations your API cannot express (for example deterministic signing when only randomized
  signing is public) are reported as not tested.
- ML-KEM and ML-DSA cases come from ACVP only. Edge inputs ACVP lacks are built by hand from
  the screening results, with expected values from the cryptol-specs model when Cryptol is
  installed.
- Side channels, constant-time behaviour, randomness quality and memory safety are out of
  scope.
- Large LMS and XMSS trees (H15 and up) are not generated.

## Requirements

- Python 3.10 or later, git, curl and `pdftotext` (poppler-utils).
- The toolchain that builds your code, or Docker.
- Optional: SAW 1.6 with its bundled Cryptol and solvers (`SAW_BIN`) for the Cryptol checks
  and proofs.

Fetched vectors and spec texts are cached in `~/.cache/pq-verify/` (set `PQ_VERIFY_CACHE` to
move them).

## Repository layout

| Path | What it holds |
|---|---|
| `skills/pq-verify/` | The skill: `SKILL.md`, and the resources it uses (`oracles/`, `acvp/`, `checklists/`, `difftest/`, `fetch/`, `proofs/`, `templates/`, `references/`). |
| `skills/saw-cryptol-verification/` | Supporting skill for the optional SAW proofs. |
| `skills/multi-repo-source-survey/` | Supporting skill for checking many implementations at once. |
| `.claude-plugin/` | Plugin and marketplace manifests. |
| `METHODOLOGY.md` | The method behind the skill. |

## Running the pieces by hand

The skill's scripts also run without an agent. From `skills/pq-verify/`:

- `./selftest.sh` checks that everything works on your machine: it validates the three
  oracles and runs the differential test with each bundled harness example (Python, C over
  OpenSSL 3.5, Go 1.27) whose compiler is present. It ends with `SELFTEST: all passed`.
- `oracles/*/run.sh` validate the oracles. `acvp/*-cryptol/run.sh` validate the Cryptol models.
- `difftest/run.sh` is the differential-test driver. `difftest/HARNESS.md` defines the harness
  protocol.
- `proofs/RECIPE.md`, `proofs/template/` and `proofs/examples/` cover the SAW proofs.

## License

Apache License 2.0, see [LICENSE](LICENSE). Third-party material and its licenses are listed in
[NOTICE](NOTICE).

## Citation

If you use pq-verify in your work, please cite it:

```bibtex
@software{pq_verify,
  author  = {Wang, Lingxiang and Liu, Yi and Zhang, Ying},
  title   = {pq-verify: An Agent Skill for Checking Post-Quantum Implementations Against the NIST Standards},
  year    = {2026},
  url     = {https://github.com/w93163red/pq-verify}
}
```
