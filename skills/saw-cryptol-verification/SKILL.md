---
name: saw-cryptol-verification
description: "Use when proving C, C++ or Java code equivalent to a Cryptol spec with SAW (llvm_verify, jvm_verify), especially against GaloisInc/cryptol-specs modules. Covers setup, build flags, spec imports, proof shape, and the mutants that show each proof can fail."
---

# SAW and Cryptol equivalence proofs

Paths in this skill such as `proofs/` or `fetch/` are relative to the `pq-verify` skill directory, which sits next to this skill (`../pq-verify/`). The `pq-verify` skill is the main entry point; this one supports it.

Read `proofs/RECIPE.md` too. It lists the traps by number, and the worked examples under `proofs/` show each one in a real `run.sh`.

## Setup

- Install the SAW release tarball `saw-<ver>-ubuntu-24.04-X64-with-solvers.tar.gz` from GaloisInc/saw-script. It bundles cryptol, z3, yices, cvc5, bitwuzla and abc. The SAW README lists the LLVM versions it supports (1.6 covers clang 3.5 to 23). Put its `bin` directory on `PATH` or set `SAW_BIN` to it; the scripts stop with an error if they cannot find `cryptol`.
- Fetch the spec with `python3 -I fetch/sources.py cryptol-specs`. Each `run.sh` sets `CRYPTOLPATH` to `sources/cryptol-specs` plus its own proof directory. `PQ_VERIFY_SOURCES` moves the whole `sources/` directory.
- Validate the spec before you trust a proof against it. Run its bundled tests and the ACVP vectors (`acvp/mlkem-cryptol/run.sh`, `acvp/mldsa-cryptol/run.sh`). One cryptol-specs ML-KEM-1024 KAT takes about a minute.

## Decide whether a proof is the right tool

- To find spec mismatches across many implementations, do not start with full proofs. One target takes hours to prove, and proofs of well-known libraries found no mismatch. Screen by reading first, then confirm each suspect with a concrete test. The `pq-verify` skill gives that order. Use SAW last, for the implementations that matter most.
- Real mismatches are most often version drift or a boundary. Version drift means Kyber round 3, the FIPS 203 or 204 drafts, or Dilithium 3.1. FIPS 203 Appendix C and FIPS 204 Appendix D list every input-output difference. The screening checklists in `checklists/` hold the markers.
- Start a new proof from `proofs/template/` and the worked example under `proofs/examples/` whose code is closest to yours: OpenSSL for ML-KEM in C, pq-crystals/dilithium for ML-DSA. Much ML-KEM and ML-DSA code derives from the pq-crystals reference code; if yours does, diff it against the example's source first and reuse the mirrors and glue that still apply.

## Run SAW processes safely

- Stop only PIDs you started. Save `$!` or wrap the run in `timeout`. Never use `pkill -f` or `killall` on saw or cryptol, because that also stops runs you did not start. A memory watchdog kills only the PIDs its own script wrote to a pid file. It never kills a process tree computed from `ps`. In awk, a test such as `a[p[x]]` creates the key, so one such tree walk selected every process on the machine.
- Cap memory on any SAW run whose peak you have not measured: `saw +RTS -M8G -RTS script.saw`. The GHC runtime reserves a huge address space, so cap the heap with `-M`, not with `ulimit -v`. Uncapped symbolic-offset store experiments passed 26 GB.
- Cap your own parallel runs, for example at 6 on 24 cores. If you run several proofs at once, give each proof's scripts a distinct prefix (the examples use `a1_`, `a5_`). Different proofs tend to use the same names (`codec.saw`, `ntt.saw`), and a distinct prefix shows in a process listing which run is which.
- Stopping `saw` leaves its solver processes running with parent PID 1. Before you stop a saw, read its solver children from `/proc/<saw pid>/task/*/children`, then stop the saw and those children in the same command. To find orphans later, list `pgrep -x 'z3|yices|cvc5|bitwuzla'` with each process's ppid and `/proc/<pid>/cwd`. Kill by PID only an orphan whose cwd is inside your own proof directory.
- Do not edit `run.sh` or `mutants.sh` while it runs. bash reads a script as it executes it, so an edit mid-run makes the running copy execute shifted text or fail with `syntax error near unexpected token` or "unexpected EOF". Edit a copy and start it as a new run.
- Have a mutant runner write each mutant's saw PID (`$!`) to `<mutant dir>/saw.pid` when it starts the mutant. If you then change the runner, you can stop the old mutants by their recorded PIDs. Give the rerun a new mutant directory.
- Record the right PID. In `(cd "$D" && timeout T saw x.saw &); echo $!`, the `&` backgrounds the whole `cd && timeout` list, so `$!` is a bash subshell. A kill of that PID leaves timeout and saw running. Put `cd "$D"` on its own line inside the subshell, then `timeout T saw x.saw > log 2>&1 & echo $! > saw.pid; wait $!`. Then `$!` is timeout's PID, and timeout forwards SIGTERM to saw. A runner that fans mutants out with `xargs -P` must record the xargs PID as well. Stopping only the runner script leaves xargs starting mutants one by one.
- Have every standalone script (`exhaust.sh`, `mutants.sh`) set its own `PATH` to `$SAW_BIN`. Started from a plain shell without it, every lemma prints FAILED with `cryptol: command not found`.

## Rerun a proof independently

- Delete the cache stamps for the exhaustive checks first (`rm -rf build/` in the copy does it). A cached pass is a claim, not evidence.
- Rerun from a copy, so the original `build/` stays for comparison: `rsync -a --exclude build <proof dir>/ <scratch>/`. Put `<scratch>` on a disk with room. One SAW rebuild takes hundreds of MB, so avoid a small tmpfs `/tmp`. Set `PQ_VERIFY_HOME` to the pq-verify skill directory, so the copy finds the shared spec files, and `PQ_VERIFY_SOURCES` if the sources are not in `~/.cache/pq-verify/sources`. Start it as `cd <scratch> && echo $$ > pid && exec ./run.sh --mutants > log 2>&1`, so the recorded PID is `run.sh` itself.
- Check that the log shows each lemma recomputed, with a test count and a time per lemma, not a "cached" line.
- To queue reruns when memory is short, start a small `nohup` script that waits while `/proc/<running pid>` exists, then starts the next `run.sh` in the background and writes its `$!` to a pid file.

## Check what the mutants caught

- Compare the names of the caught mutants with the names the runner defines, not only the counts. Cut each name with the runner's own field separator, because separators differ (a BoringSSL proof uses `@`, a libgcrypt proof uses `|`). Check that the number of names you extract equals the runner's mutant count. Then run `LC_ALL=C sort -u` on both lists and `LC_ALL=C comm -3 defined caught`, which must print nothing. Without `LC_ALL=C`, `comm` reports "not in sorted order". A mutant that edits two files has two rows with the same name, so `sort -u` matters.
- Count the caught lines whose failure field is empty. That count must be 0.
- When a results table splits mutants per function, pull the backticked names out of the table rows and `comm -3` them against the caught list too. Select the column by field number (`awk -F' \\| '`, then print `NF` once to confirm the column count). A wrong field index extracts 0 names, and `comm -3` then lists every caught mutant.
- Copy names from the run log, not from a summary someone wrote.
- Sometimes a mutant counts as caught only because bitwuzla answered sat and what4 then could not parse the model. Confirm that catch yourself. Copy the mutant's proof dir, change that step's solver to `(offline_smtlib2 "<dir>/goal")`, rerun saw (it writes the goal and admits it), and run bitwuzla on each dumped file. The names contain spaces (`goal.JVM array-is4.smt2`), so quote them. SAW writes one file per postcondition clause, and at least one must print `sat`.
- A mutant that times out at its expected step during a loaded full run is not a pass. Rerun that mutant alone on a quiet machine.

## Import spec names

- Instantiated cryptol-specs modules do not re-export names that the spec brought in with `import submodule X`. A qualified `Spec::NTT` then finds the submodule, not the function. Import the submodule itself: `import ...Instantiations::ML_KEM1024 as Spec` followed by `import submodule Spec::NTT as SpecNTT`, then use `SpecNTT::NTT`.
- `private` names (naive reference versions, their equivalence properties) cannot be reached from outside, though `:m` in the REPL shows them. Restate them yourself, or copy them verbatim with a script that the run reruns (`extract_private.py` in the OpenSSL and SymCrypt examples).

## Build bitcode for llvm_verify

- Compile the single source file with clang yourself, outside the target's build system. Then run `clang -E ... | grep '^# [0-9]* "/usr/include'` to see which system headers filled in for headers the project generates from templates. Decide whether any of them can change the code under proof, and record that decision. To decide, grep the source file for `#if` and `#ifdef` and check that no macro it tests comes from a leaked header.
- At `-O1` and above, clang inlines static helpers, so `llvm_verify` cannot find them. Check with `llvm-nm x.bc`, and build with `-fno-inline` or `-O0` when you need each function for compositional overrides. Record the flags as an assumption.
- Leave the backend-selecting macros (AVX2, NEON, ppc asm switches) undefined to get the portable path, and say which backend each proof covers.
- Treat fetched source as untrusted. The proofs compile it only to LLVM bitcode. Before you rerun someone else's `run.sh`, grep it for clang calls that do not emit bitcode. A differential test that runs target code natively builds from a `git archive` copy, never inside `sources/`.

## Set up jvm_verify for Java

- Compile with `javac --release 8 -g`, and give `saw -b` a JDK 17 or 21 home such as `/usr/lib/jvm/java-21-openjdk-amd64/bin`. SAW 1.6 loads that runtime image. Pass `-c` as an absolute path.
- `jvm_verify` starts with static fields uninitialized, so a `static final` table such as zetas is not set yet. To get the values, compile a small probe class in the same package that returns the table, and read it with `jvm_extract`, which does run `<clinit>`. Prove those values equal the spec constants. Then pin them in each precondition with `jvm_alloc_array`, `jvm_array_is` and `jvm_static_field_is`. Record "nothing writes the table after init" as an assumption.

## Shape the proof

- For a whole NTT, a single goal of code against spec can run for hours. Split it into two steps.
  1. Prove the code equal to a bit-exact Cryptol model, for every input and with no precondition. Use the reduction helpers as uninterpreted overrides.
  2. Prove the model equal to the spec layer by layer, under the coefficient bounds.
  If a scalar bitvector-to-`Z q` lemma has at most about 2^24 inputs, check it with `:exhaust`, split into slices that run in parallel. If SAW cannot evaluate a spec function such as `NTTInv` (recip on `Z q`), prove that lemma with Cryptol's `:prove`.
- Proving the arithmetic equal does not show that the required input checks are there. FIPS 203 section 7.2 requires a type check and a modulus check on `ek` before Encaps (`ByteEncode12(ByteDecode12(ek)) == ek`). Section 7.3 requires the matching checks on `dk` and `c` before Decaps. Spec models usually leave these out, and decoders such as `poly_frombytes` often skip the modulus check. For every target, record where these checks happen along the API call path, or that they are missing. FIPS 203 lets the caller or other means assure the ek and dk checks (SP 800-227). Only the ciphertext length check must run on every Decaps. A library that skips the ek or dk checks pushes them onto its callers. Record it that way, not as a spec mismatch.
- When a decoder does the modulus check itself and returns a flag, prove both parts in one spec: `llvm_return` of `if valid b then 1 else 0` plus `llvm_conditional_points_to {{ valid b }} out (decoded b)`. That proves the check is there and correct. You still need to show every Encaps path calls that decoder.
- If such a decoder (a loop with an early `return 0`) stalls every solver at `-O1`, build it at `-O0`. At `-O1` clang folds the early return into the loop latch, the input pointer becomes a phi that advances only on the valid path, and SAW then reads through a symbolic offset. At `-O0` the pointer stays concrete, and BoringSSL's `scalar_decode_12` proved in seconds.
- To make the glue fast, do the following.
  - Give each butterfly a name in the model (`ctTop`, `ctBot`), prove per-butterfly lemmas, and keep the butterflies uninterpreted in layer glue. That takes under 1 s per layer, against more than 20 min with the butterflies inlined.
  - Prove the glue at the generic Integer instance. Pass in the ring facts it needs (R times R^-1 equals 1) as hypotheses, and prove their `Z q` forms on their own.
  - State bitvector-to-`Z q` lemmas over narrow zero-extended types (`toZ (zext x + zext y)` over `[16]`). Cryptol z3 proves those instantly. The same statement over `[32]` with a range precondition, or with `%` or `>>`, times out. Take Barrett reduction to `Z q` through one bitvector-only exact-division lemma, `x < B ==> x == (x/q)*q + zext (reduce x)` with width bounds on `x/q`, proved by z3 or bitwuzla. Then the glue needs only the zext hom lemmas, so base multiplication needs no `:exhaust`.
  - For a round-trip statement through `Z q`, such as FIPS 203's modulus check `ByteEncode12(ByteDecode12 b) == b`, take three steps. First, prove each spec function equal to "bit shuffle composed with a per-field map" (`ByteDecode12 b == map toZq12 (fields12 b)`, with z3 and the conversion uninterpreted). Next, rewrite with those equations and fuse the two maps into one bitvector function, `rt12 = toBitVec12 . toZq12`. Then the goal has no Integer terms, and bitwuzla closes it in seconds with `rt12` uninterpreted, given the per-field fact `(rt12 f == f) == (f < q)` checked by `:exhaust`. Rewriting the composition directly does not fire, because the spec builds intermediate arrays between the two conversions. Whole-statement `:prove`, and z3 with both conversions uninterpreted, each ran past 10 minutes. Worked example: `proofs/examples/openssl-mlkem/a1_modcheck.saw`.
- Choose a solver for each step (`let acc_solver = z3;`), and have the mutant runner switch it to bitwuzla. z3 proves whole-array goals quickly, but it can take 15 min or more to reject a mutant that bitwuzla rejects in seconds. Use one form for every solver line (`let x_solver fns = w4_unint_z3 fns;`), so the runner's swap regex always matches. Treat a swap that matches nothing as a setup error, because that mutant's step can then sit on z3 until the timeout.
- SAW 1.6 `prove_print` prints nothing when it succeeds. Print a `step: <name>` line before each step, so a failure can be traced to its step.
- A mutant runner counts a mutant as caught only when SAW fails at the step that mutant targets. Print the last step that passed and the first failure line for each mutant, and compare them with the expected step.
  - A nonzero exit caused by a load or type error does not count.
  - A `timeout` kill (exit 124) does not count either, and it also leaves the last `STEP` line at the expected step. Make the runner print TIMEOUT for exit 124, and require a failure line (`Subgoal failed`, `unsolved`, `Counterexample`).
  - Test the failure field itself, for example `awk -F'|' '$3 !~ /Subgoal failed|unsolved|Counterexample|Invalid/'`. A case-insensitive grep for `FAILED` also matches every good `Subgoal failed` line. Grep for misses with the exact strings `NOT CAUGHT` and `TIMEOUT`.
  - Put "All overrides failed during structural matching" in the runner's failure regex too, because a mutant that swaps hash calls can fail that way.
  - Under `set -o pipefail`, `grep -c` on a zero count exits 1 and ends the script, so write `grep -c ... || true`.
- Write each mutant so it computes a wrong value (wrong offset, wrong comparison, wrong operand). A mutant that skips a write, such as a loop that stops one short, fails with a memory-load error in the postcondition instead of a counterexample. Treat that as unclear, not as a catch. A mutant that exits 0 is either a missed bug or an equivalent mutant. Removing `n++` at the last use of `n` changes nothing, so change `n++` to `++n` instead.
- Write a Cryptol bridge between the implementation's representation (`[256][16]`, each value < q) and the spec type (`[256](Z q)`). Use the type's documented invariant as the precondition. If a function matches the spec only on a narrower range (for example a d=1 compress that is right only on centered inputs), prove it on that range. Find a counterexample just outside the range, and record which caller guarantees the range. The postcondition `out == fromSpec (spec (toSpec in))` also shows the invariant is restored.
- Work bottom up, and reuse each proven function as an override in the proofs above it. Override hash and XOF calls with the spec's own functions, and state that as trusted.
- Every proof must be seen to fail. Compile a scratch copy of the source with one deliberate break and confirm SAW gives a counterexample. Never edit the fetched tree.

For q near 2^23 (ML-DSA), read `references/large-modulus.md`. It covers cvc5 in bit-vector-as-integer mode, yices for `Z q` glue, `-O0 -fwrapv`, and generated constant lemmas.

For samplers (rejection samplers, CBD, matrix generation driven by an XOF), read `references/sampling.md`. It also covers the ML-DSA samplers: two-call rejection samplers split by the first call's count, ExpandMask and SampleInBall, and hash-derived test streams that reach every branch.

To compose proved functions into a higher layer (K-PKE, KEM top level), read `references/composition.md`. It covers rebuilding everything as one module so overrides apply, `-O0 -fwrapv`, range postconditions on leaf overrides, and staged glue.

## Validate the spec before you prove against it

- Turn each ACVP vector (`prompt.json` plus `expectedResults.json`, filtered by `parameterSet`) into its own closed Cryptol module with a `result : Bool`, and run one cryptol process per vector in parallel. `:check` evaluates concretely and runs about three times faster than `:prove` on a closed vector. Measured on cryptol-specs, ML-KEM-1024 takes about 10 s per vector. ML-DSA-87 takes about 2 min for keyGen, about 5 min to sign, and about 1.7 min to verify. Measure one vector before you size a run. `acvp/mlkem-cryptol/run.sh` and `acvp/mldsa-cryptol/run.sh` do this.
- When the spec ships a "specification" and an "optimized specification", check which functions are aliases and which are rewritten. Point implementation proofs at the plain spec, and run the vectors against that same module. Do not trust random `:check` claims of equivalence between the two.
- Restate the core algorithms (NTT, inverse NTT, base multiplication) yourself and `:prove` them equal to the spec's versions. Check your restatement line by line against the official FIPS text in `refs/` (`fetch/refs.sh` downloads it), not against memory. To find an algorithm, grep the text for "Algorithm N".
- Add a negative control to every validation run, such as a mutated vector or constant that must fail. A harness that always says True then gets caught.
- When a tested property is an implication from a precondition, check that the random inputs actually meet the precondition. Cryptol `:check` tries an all-zeros input first, and a precondition that is false at zero makes that case vacuous. In a libgcrypt proof, `genFills` is false for seed d = 0. Give such a negative control fixed seeds that are known to meet the precondition.
- Have the vector generator build the negative control itself, and have the run script require exactly `NEG False`. A hand-patched control can turn into a load error such as `Value not in scope: result`. That is neither True nor False, so a pass count alone does not flag it.
- In scripts, pick files with shell globs (`K*`), not `ls | head`. `ls` may be aliased to a tool with different output.
