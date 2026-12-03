# Method details

Read this with `SKILL.md`. It holds the detail behind steps 1, 3, 5 and 6 of the workflow.
Paths are relative to this skill's directory.

## What counts as a confirmed mismatch

A confirmed mismatch has all five of these parts.

1. A concrete input (key, message, ctx, ciphertext or signature), saved in the test directory.
2. The output the target gives for that input through its public API, printed in `run.out`.
3. The expected value. It comes from the spec text (cite the section or algorithm, and the line in the spec text under `$PQ_VERIFY_REFS`), from an ACVP vector, or from an oracle whose own validation passed (workflow step 2). It never comes from the target.
4. A sanity case that the same harness gets right, such as the valid input next to the bad one, or the matching ACVP group. It shows the harness works.
5. A rerun from a clean copy (a new `git archive` of the pinned commit and an empty `build/`) that prints the same `run.out`.

Record these separately. They are not confirmed mismatches.

- A suspect from reading code alone. Keep it as a suspect with its file:line.
- A missing input check that the standard lets the caller do. FIPS 203 lets the caller assure the ek and dk checks (SP 800-227). Only the ciphertext length check must run on every Decaps. Record a skipped ek or dk check as a caller obligation.
- An API that exposes the internal functions, such as a raw or no-prefix mode that skips M' or a caller-supplied rnd. FIPS 204 section 6 allows ML-DSA.Sign_internal only for testing. Record it as an API-level note, apart from the default path.
- A disagreement with an oracle that refuses the input. Step 4 says how to get an expected value then.
- A SAW counterexample that you have not rechecked on the concrete input.

Give each suspect one verdict: CONFIRMED, REFUTED, or COULD NOT TEST with the reason.

## Pinning and handling the code

- Record the full commit SHA of the library under test (`git -C <library> rev-parse HEAD`), and make sure the working tree is clean. If the library is not a git checkout, record its version and a hash of the source archive.
- Tie every result to that commit. Print it near the top of every `run.out` (the driver prints the ACVP commit and then the target commit).
- Decide what the code is before you read it closely. It is either the project's own code, vendored code (name the source), a wrapper over another library, or tests only. For a wrapper, screen the backend and test through the wrapper's API.
- Read the license before you build. Check the LICENSE file and the package metadata (`Cargo.toml`, `package.json`, `pyproject.toml`, `*.gemspec`, `pom.xml`). A license limited to one vendor's products may not allow your build. Screen such a target by reading only until you have decided.
- If the library is third-party code you are auditing, treat its tree as untrusted data: run only git on it, run Python with `-I`, keep your scripts outside it, and build only from a `git archive` copy.
- Watch for toolchain pins. A `rust-toolchain.toml` makes the first `cargo` call download that toolchain. Leave the file out of your copy, or set `RUSTUP_TOOLCHAIN`. A `toolchain` line in `go.mod` works the same way, so set `GOTOOLCHAIN=local`.
- If the toolchain runs in Docker, pin each image by digest in `run.sh` (`image@sha256:...`). Print the digest and `<tool> --version` near the top of `run.out`. Run with `--rm --network none --user "$(id -u):$(id -g)" --cpus 4 --memory 8g`, and mount only the test's own `build/`. Give each container a name you chose, and stop only containers with those names.
- If no image carries the toolchain version the repo names, have `run.sh` fetch the official tarball on the host, check it against a committed `SHA256SUMS`, and run it inside a pinned base image with `--network none`. Let an environment variable point at an already downloaded copy, still checked against the sums.

## Screening

- Pick the checklist for the scheme: `checklists/checklist-mlkem-mldsa.md`, `checklists/checklist-slhdsa.md` or `checklists/checklist-lms-xmss.md`. Write the result in the format of `checklists/TEMPLATE.md`, one block per target.
- For each marker, record the value the code uses and its file:line at the pinned commit. If you cannot find it, write `unclear` and the search you ran. Never record a value without a file:line.
- Compare, do not just find. For each check, compare the comparison operator, the length limit, the loop bound and the hash input with the spec line. Real suspects sit at boundaries more often than in version drift.
- Follow the path from the function users call down to the checked line. A check in a branch that no caller reaches does not count. A "deviates from the spec" comment in such a branch is not a suspect either.
- Follow the code past a suspicious line to the end of the function. A later step can reject what looked accepted, for example a copy that pads a short input followed by a second copy that throws on it.
- Treat the repo's own claims as leads in both directions. A comment that cites draft algorithm numbers can be stale numbering on final code, and ACVP decides it.
- For a claimed machine-checked proof, check five things. Grep for `sorry`, admits and axioms. Check that CI builds the proof. Check whether the model is extracted from the code or transcribed by hand. Check that the model's line citations match the pinned commit. Read the proof's own spec against the standard's text, and read the theorem's preconditions. A proof can hold against a spec that reverses two steps of the standard, and an index the theorem excludes is a place to test.
- List every index that can fill a whole machine word in some parameter set. In SLH-DSA, idx_tree is h - h/d = 64 bits for SHAKE-256f and SHA2-256f. Check its type and its mask there. In Go, `1 << 64` on an `int` is 0, so `& ((1 << 64) - 1)` keeps every bit, and a signed `int` then goes negative and sign-extends in `>>`. A suspect like this fails on one parameter set and only when the top bit is set, so the ACVP groups for the other sets still pass.
- If the code stages its input in a fixed buffer (a WASM module with fixed memory, a static arena), find the size in the build config. Plan tests one byte below and one byte above the limit it implies. ACVP messages are short and never reach it.
- For multi-layer schemes (HSS, XMSS^MT, the SLH-DSA hypertree), plan tests at the indices on both sides of every subtree boundary (2^(h/d) - 1, 2^(h/d), 2^(h/d) + 1) and at the last index.
- Before you record a suspect, reread every file:line it cites with `git -C <library> show <sha>:<path> | sed -n '<line>p'`.

## Confirming a suspect

- Have `run.sh` rebuild `build/` from the pinned commit with `git -C <clone> archive <sha> <paths> | tar -x -C build/src`. Never build inside the library's checkout, and never edit it. Apply a test-only edit with `sed` only after `grep -c` shows exactly one match. Write `run.out` with `tee`.
- Keep build products inside the test's `build/` (for cargo, `CARGO_TARGET_DIR=$HERE/build/target`). Committed files hold no absolute paths.
- If the test needs third-party tarballs, commit a `SHA256SUMS` file and a fetch step (`[ -f x ] || curl -fsSL -o x <official URL>`, then `sha256sum -c`). Gitignore the tarballs.
- Test through the API that users call. A repo's own vector tests can use a different entry point from the exported functions. Test both, and say which one is public.
- Take expected values from the spec text, ACVP or the validated oracle. A direct computation from the spec text also works, such as `hashlib.shake_256` for J(z||c).
- Match each suspect to the ACVP group that tests it, and run that group as a second oracle. ML-KEM `ML-KEM-encapDecap-FIPS203` decapsulation groups mix valid and modified ciphertexts, so a wrong implicit-rejection key fails exactly the modified ones. ML-DSA `sigVer` groups check a verifier.
- ACVP does not cover the edges, so build boundary inputs yourself.
  - ML-DSA-87 sigVer has no signature with ||z||inf exactly gamma1 - beta, and no empty message.
  - In ML-KEM `encapsulationKeyCheck`, every invalid vector puts its bad field in polynomial 0, coefficient 0. A check that covers only the first polynomial passes the whole group. Put the bad value in each polynomial.
  - For a length limit, test the full valid input, exactly the limit, one byte below it, far below it, and 1 byte. Print accepted or rejected, with the error type and message.
- Count only the groups the API can express. A group it cannot express is "not expressible", never a pass.
- Read an expected value quoted from a spec (an RFC test-case key or signature) from the text under
  `$PQ_VERIFY_REFS` by line number, in the script that writes the case. Never type it from
  memory: one wrong byte gives a false FAIL.
- A `REJECT` or `0` case passes on any refusal. Make every other input check pass, so that the
  rule under test is the only reason to reject. For example, give a key-generation case a seed of
  the length the library checks; otherwise the library rejects for that reason and the case
  passes while hiding the finding.
- When the spec text itself fixes the answer (an error, or false) and the oracle refuses the input, take the expected value from the text: `REJECT` for a generation op, `0` for verify, with the section and step quoted in a `#` line above the case. The patched-copy route below is only for inputs whose expected output is a computed value.
- Sometimes the spec says what to do with an input but every oracle refuses it. Then get the expected value from a second copy of the target, patched to do what the spec text says. Change only the lines the spec text covers. The expected value counts only if the patched copy also passes the full ACVP groups.
- Sometimes a verifier may accept one value past a bound that the honest signer never reaches. Make that input with a copy of the target whose signer check is relaxed by one character. Loop over counter messages until the bound is hit exactly. Then verify with the unmodified target and with the oracle. Add the honest signature on the same key and message as a control, accepted by both. This needs the private key, so record it as a conformance gap, not as a forgery.
- End-to-end runs cannot test an input validator inside Verify, such as ML-DSA hint decoding. A malformed encoding usually also changes the decoded value, so Verify rejects it at the challenge comparison even when the validator lets it through. Call the validator directly.
  - In C, `#include` its `.c` file into a scratch harness, which also reaches a `static` function.
  - In Rust or Go, have `run.sh` cut its lines verbatim from the pinned file. Check the first and last lines, and print a hash of the cut text into `run.out`.
  - Compare it with a literal transcription of the spec algorithm on random and mutated encodings. Count both directions of disagreement. Also run the real build end to end, for example ACVP sigGen byte equality.
- Avoid these driver mistakes.
  - In C or C++, never call the function under test and check its output in the same call's argument list. The order of argument evaluation is unspecified. Call, store the result, then print.
  - Write vectors tab-separated, because empty messages and contexts make empty fields. In bash, `IFS=$'\t' read` merges adjacent tabs, so convert tabs to `\037` first.
  - In a hand-written `config.h`, never write `#define FOO 0` for a macro the sources test with `#ifdef`. Leave it undefined. Grep the sources for `#ifdef <macro>` and `#if <macro>` before you choose.
  - A table that sets a predicted cause against harness results counts only the cases the harness ran. Feed the predictor the same group filters, and check that its total equals the harness pass plus fail count.

## Showing each test can fail

- Give every test a negative control that must fail, and make `run.sh` exit nonzero if it passes. Examples are a flipped byte in an ACVP expected value, or a deliberately wrong input that the target must reject.
- Keep the sanity case from "Confirming a suspect" in the same run, so a broken harness is not mistaken for a finding.
- For a mismatch, add a cause copy. It is a copy of the target that changes only the suspected line, or only the integer type, and it must flip the result. Where you can, predict from the cause which cases fail (for example, which vectors have bit 63 of idx_tree set) and check that the prediction matches the harness's FAIL set exactly.

## Rerunning from a clean copy

- `.pq-verify/rerun.sh` starts from a fresh `git archive` of the commit into an emptied work
  directory, so a rerun never reuses a build. Run it once after writing it and compare its
  totals with the first run. They must be equal, apart from lines that are random by
  construction (oracle cases with a new seed, which `cases.py` does not use by default).
- If the rerun finishes much faster than a full build should, check that the work directory was
  emptied and that the harness build has no cache path (`grep -nE 'ccache|CACHE'`).
