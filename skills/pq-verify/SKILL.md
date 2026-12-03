---
name: pq-verify
description: "Check whether the current repository's ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), LMS/HSS (RFC 8554) or XMSS/XMSS^MT (RFC 8391, SP 800-208) implementation follows the standard. Use when the user invokes pq-verify, or for requests such as \"check whether my ML-KEM follows FIPS 203\" or \"is my SLH-DSA conformant\". Finds the schemes and API in the code, validates the bundled oracles against NIST ACVP vectors, screens the code, writes and runs a differential-test harness, proves the test can fail, writes a report, and leaves a rerun skill in the repo."
argument-hint: "[scheme or path, optional]"
---

# Verify a post-quantum implementation against its standard

A test suite checks the cases its authors thought of. This skill checks the repository's
implementation against the standard itself: every NIST ACVP vector, random inputs whose
expected values come from validated reference oracles, and the input checks the spec requires.
It reports each mismatch as a concrete input with the expected and actual output, and it leaves
a project-local skill so the next agent can recheck a change. The user does not write any code.
You do the work below.

## Where things are

- `PQV` is this skill's base directory, the folder that holds this `SKILL.md`. Your agent
  loaded this file from a path; use its directory. Every path below that does not start with
  `.pq-verify/` is relative to `PQV`. Before step 1, run `export PQV=<that directory>`, and use
  absolute paths for everything you pass to the scripts.
- `.pq-verify/` in the user's repository holds everything you write: the harness, logs, the
  screening table and the report. Create `.pq-verify/.gitignore` containing `work/`, so build
  output stays out of git. Do not touch the repository's own `.gitignore`.
- Fetched vectors and spec texts go to `~/.cache/pq-verify/` (set `PQ_VERIFY_CACHE` to move
  them). Set `PQ_VERIFY_WORK=<repo>/.pq-verify/work` for every script you run.
- Step 2 downloads the pinned NIST ACVP vectors and spec texts once (git and HTTPS). If your
  agent runs commands in a sandbox that blocks the network or writes outside the repository,
  ask the user for network access for that step, and
  set `PQ_VERIFY_CACHE=<repo>/.pq-verify/cache` unless they allow writes to `~/.cache`. Such a
  sandbox may also treat `.agents/` and `.claude/` as read-only; step 8 then needs the user's
  approval to write there.
- Internal references: `references/method.md` (what counts as a mismatch, screening and
  confirming in depth), `difftest/HARNESS.md` (the harness protocol), `difftest/README.md`
  (what the vectors cover), `checklists/` (one per scheme), `templates/` (report and rerun
  skill), `proofs/RECIPE.md` (optional SAW proofs).

## Rules

- Never modify product code, tests or build files of the repository, unless the user asks.
  Your harness lives in `.pq-verify/harness/` and builds against a copy.
- Never weaken a check, a vector or an expected value to make a run pass. A failure is a
  finding until you show it is a harness bug.
- Ask once before the first build or run of the user's code, and say what you will run. After a
  yes, build and run without asking again. If a toolchain is missing, ask before you use a
  Docker image, and pin that image by digest.
- Ask only what you cannot observe from the code. Answer everything else yourself.
- Stop long runs by the PIDs you started, never by name pattern.

## Workflow

Keep a checklist of these nine steps and finish each before the next. Each step writes a file
under `.pq-verify/` that a later step reads. You may read code for step 3 while the step 2
validation runs, but rely on nothing until step 2 has passed.

### 1. Identify what the repository implements

- Search the code for each scheme. Useful markers: `ML-KEM`, `Kyber`, `3329`, sizes `800`,
  `1184`, `1568`, `2400`, `3168`; `ML-DSA`, `Dilithium`, `8380417`, sizes `1312`, `1952`,
  `2592`, `4627`; `SLH-DSA`, `SPHINCS`, `FORS`, `WOTS`; `LMS`, `HSS`, `LM-OTS`, typecodes;
  `XMSS`, OIDs. Confirm each hit by reading the code, not the file name.
- For each scheme, list the parameter sets it supports and the public API entry points users
  call (exported functions, classes, CLI). Note which inputs the API takes: seeds for
  deterministic keygen, the encapsulation randomness m, the signing randomness, a context
  string, internal or pre-hash variants. These decide which test groups can run.
- Decide what the code is: the project's own implementation, vendored code (name the source),
  a wrapper over another library (then the backend is the real target), or tests only.
- Record the language, the build system, and the commit: `git rev-parse HEAD`, and
  `git status --porcelain` to see uncommitted changes. Ignore `.pq-verify/` and
  `.agents/skills/verify-*` and `.claude/skills/verify-*`, which this skill writes. Tests use the commit, so tell the user if
  anything else is uncommitted.
- Write `.pq-verify/target.md`: schemes, parameter sets, entry points with file:line, language,
  build command, commit. If the repository implements no scheme this skill covers, say so and
  stop.

### 2. Fetch the vectors and validate the oracle

```
"$PQV/fetch/refs.sh"                          # spec texts (needs curl and pdftotext)
python3 -I "$PQV/fetch/sources.py" ACVP-Server
```

Then run the validation for each scheme found, and read its last line yourself.

| Scheme | Validation | Must end with |
|---|---|---|
| SLH-DSA | `"$PQV/oracles/slhdsa/run.sh"` | `RESULT: all SLH-DSA oracle checks passed` |
| LMS, HSS | `"$PQV/oracles/lms/run.sh"` | `RESULT: all LMS oracle checks passed` |
| XMSS, XMSS^MT | `"$PQV/oracles/xmss/run.sh"` | `RESULT: all XMSS oracle checks passed` |
| ML-KEM | ACVP only. If `cryptol` is available (on `PATH`, or in `$SAW_BIN`; ask the user where SAW is installed if neither), also `python3 -I "$PQV/fetch/sources.py" cryptol-specs` and `"$PQV/acvp/mlkem-cryptol/run.sh"` | `ALL PASS` |
| ML-DSA | ACVP only. With Cryptol, `"$PQV/acvp/mldsa-cryptol/run.sh"` (over an hour; `ONLY=keyGen,negControl` for a quick check) | `TOTAL` with no fail or error |

Each validation includes a negative control that must fail. If a validation does not pass, or
its negative control is not caught, stop and tell the user. Nothing later can be trusted.

### 3. Screen the code with the checklist

Use `checklists/checklist-mlkem-mldsa.md`, `checklists/checklist-slhdsa.md` or
`checklists/checklist-lms-xmss.md`. For every marker, find the value the code uses and its
file:line at the recorded commit, and give a verdict. Write `.pq-verify/screening.md` in the
format of `checklists/TEMPLATE.md`: one table per scheme with columns check, file:line, value,
verdict, and the test that would confirm it. `references/method.md` ("Screening") says how to
read code for these markers. Every suspect becomes a hand-made case in step 5.

Keep one row for every marker of the checklist, including the ones that do not apply
(`not-applicable`), and the verifier input checks (the V rows) one by one. Then run

```
python3 -I "$PQV/checklists/check_screening.py" "$PQV/checklists/<checklist>.md" .pq-verify/screening.md
```

and do not start step 4 until it prints `OK`. A merged row such as "malformed inputs: partly
covered" does not count.

### 4. Write the harness

Read `difftest/HARNESS.md`. It defines the protocol between the test driver and the harness:
one request line in (`op`, parameter set, hex arguments), one answer line out.

- Write the harness yourself in the repository's language, in `.pq-verify/harness/`, against
  the public API from step 1. Start from the closest example: `difftest/adapters/c-openssl/`
  (C), `difftest/adapters/python/` (Python), `difftest/adapters/go-stdlib/` (Go). For another
  language, follow the same line loop.
- Build it against the copy that the driver exports to `$PQV_TARGET` (see step 5), never
  against the working tree. `BUILD` runs with the run directory (`$PQV_BUILD`) as its working
  directory, so refer to the harness as `"$PQV_REPO/.pq-verify/harness/<file>"` and to outputs as
  `"$PQV_BUILD/<file>"`, never by relative paths. For an interpreted language, point the import path at the package
  root inside `$PQV_TARGET` (for example `$PQV_TARGET/src`).
- Read "Mapping ops to the library's API" in `difftest/HARNESS.md` for check ops that the
  library folds into encaps or decaps, and for randomness hooks.
- Answer `UNSUPPORTED` for every op or parameter set the API cannot express, and list them.
  Do not reach into private internals to fill a gap unless the user agrees. Say which you used.
- Catch every error: `0` for verify and check ops, `REJECTED <message>` when the library
  refuses a generation op, and `ERROR <message>` only when the harness itself fails.

### 5. Run the differential test

Run it from a clean `git archive` copy of the recorded commit:

```
TARGET_SRC=<repo> TARGET_PIN=<commit> \
BUILD='<compile .pq-verify/harness against $PQV_TARGET, output into $PQV_BUILD>' \
ADAPTER='<command that runs the harness>' \
PQ_VERIFY_WORK=<repo>/.pq-verify/work DIFFTEST_BUILD=<repo>/.pq-verify/work/difftest-<scheme> \
"$PQV/difftest/run.sh" <mlkem|mldsa|slhdsa|lms|xmss> [--param <set> ...] [--random N]
```

- `cases.py` always adds `check/<marker>/...` cases: the verifier input checks of the
  checklist (public key and signature lengths, typecodes, levels, index bounds), with expected
  values from the validated oracle. They run with or without `--random`. A FAIL there is a
  suspect for that marker, like any other FAIL.
- Add `--random N` for SLH-DSA, LMS and XMSS: N oracle-made cases per parameter set, with
  mutations (`--random 2` is a good default). For SLH-DSA these also add a valid pre-hash
  signature for each of the 12 hash functions, which ACVP lacks for some. XMSS has no ACVP
  vectors, so its cases are oracle-made only.
- The run must end with `RESULT: all cases passed and every negative control failed as it
  must`. The negative controls show the comparison works and that the harness really calls
  the library.
- For every FAIL, take the case from `report.txt` and `cases.tsv` in the run directory: the
  concrete input, the expected value and the actual output. Check the harness first (argument
  order, hex decoding, interface, parameter set). Then confirm or refute it as
  `references/method.md` ("Confirming a suspect") describes.
- Add hand-made cases for the screening suspects and for what ACVP does not reach (see the
  coverage section of `difftest/README.md`). Write them to `.pq-verify/runs/<scheme>/hand-cases.tsv`
  in the `cases.tsv` format and rerun with `EXTRA_CASES=<that file>`. Take their expected values
  from the spec text, an oracle CLI (`oracles/slhdsa/oracle.py`, `oracles/lms/cli.py`,
  `oracles/xmss/cli.py`), the spec text itself when it fixes the answer and no oracle takes the
  input (for example a context longer than 255 bytes: `REJECT` for sign, `0` for verify), or,
  for ML-KEM and ML-DSA, the cryptol-specs model through
  `acvp/cryptol_eval.py` (all three ML-KEM sets and all three ML-DSA sets). Run
  `python3 -I "$PQV/acvp/cryptol_eval.py" --selftest <param> ...` once first: it reproduces an
  ACVP vector per parameter set through the same code path. Then
  `python3 -I "$PQV/acvp/cryptol_eval.py" mlkem.decaps ML-KEM-768 dk=<hex> c=<hex>` prints the
  expected answer in the harness format (needs `fetch/sources.py cryptol-specs`).
- Above each hand-made case, or block of cases, put a `#` comment line that names where its
  expected value comes from: the spec section and algorithm step with a short quote, the oracle
  command, or the `cryptol_eval.py` command. The driver ignores `#` lines.
- Put the ids of confirmed findings in `.pq-verify/runs/<scheme>/known-fails.txt` and pass it
  as `KNOWN_FAILS`. They then print KNOWN instead of FAIL, so later runs flag only new failures.
- Save the final `run.out` and `report.txt` under `.pq-verify/runs/<scheme>/`.

### 6. Show the test catches a planted bug

- Export the commit again into `.pq-verify/work/planted/` with `git archive`.
- Change one line of the implementation that the passing cases exercise: flip a constant, drop
  a reduction, remove an input check, or swap two arguments. Apply it with `sed` only after
  `grep -c` shows exactly one match. If the text occurs more than once, address the one line by
  number (`sed -i '<n>s/old/new/' file`) after `sed -n '<n>p' file` shows it, and check with
  `diff` that exactly one line changed.
- Rerun step 5 with `TARGET_COPY=<repo>/.pq-verify/work/planted` (absolute path) and
  `PQV_REPO=<repo>` in place of `TARGET_SRC` and `TARGET_PIN`, and a separate `DIFFTEST_BUILD`
  (`<repo>/.pq-verify/work/difftest-<scheme>-planted`), because the driver empties its output
  directory. It must report FAIL on the cases the change affects. Where you can, predict from
  the change which cases must fail, and check the prediction against the FAIL list. Record the
  change and the failing case IDs, and save the run under `.pq-verify/runs/<scheme>-planted/`.
- Delete `.pq-verify/work/planted/`. If the planted bug is not caught, the harness or the case
  set is too weak. Fix that, not the planted bug, and repeat.

### 7. Write the report

Fill `templates/REPORT.md` into `.pq-verify/REPORT.md`. For each finding give the spec quote
with its section, the file:line, a minimal reproduction (the command and the one input) and the
actual output next to the expected one, and the verdict (CONFIRMED, REFUTED or COULD NOT TEST).
List what was not covered: UNSUPPORTED ops, parameter sets without vectors, inputs no oracle
decides. Do not change code to fix a finding unless the user asks.

### 8. Leave a rerun skill in the repository

Write `.agents/skills/verify-<scheme>-conformance/SKILL.md` and the same file at
`.claude/skills/verify-<scheme>-conformance/SKILL.md` (the two project skill directories agents
commonly read) from `templates/verify-skill/SKILL.template.md`, and `.pq-verify/rerun.sh` from `templates/rerun.sh`, filled
with this repository's real commands, paths and names, with no placeholders left. The skill
holds the one rerun command, the covered files and functions, the sync commit, and how to tell
a real mismatch from a harness bug. The rerun includes the hand-made cases (`EXTRA_CASES`)
and the known findings (`KNOWN_FAILS`), so it passes while the known findings still fail and
flags any new failure. Then follow it once yourself, as the next agent would: run
`.pq-verify/rerun.sh` and see it pass with only the known findings listed.

### 9. Optional: SAW proofs (ask first)

For C, C++ or Java ML-KEM and ML-DSA code, offer to prove the NTT and codec layers equal to the
cryptol-specs model for every input. If the user agrees, follow `proofs/RECIPE.md`: copy
`proofs/template/` into `.pq-verify/proofs/`, and use `proofs/examples/openssl-mlkem/` (ML-KEM,
C) or `proofs/examples/dilithium-mldsa/` (ML-DSA, C) as the pattern. Run copies, never the files
inside `PQV`, with `PQ_VERIFY_HOME=$PQV`. Every proved function needs a mutant that makes the
proof fail at its step. Add the proof command to the rerun skill.

## Hand off

Tell the user, in plain words: what the repository implements, the commit, what ran, the totals
per op, the findings with their counterexamples, what was not covered and why, where the report
is, and that `/verify-<scheme>-conformance` reruns the check after a change.
