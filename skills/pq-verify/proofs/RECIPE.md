# Proving your implementation's layers with SAW and Cryptol

The differential test checks your library on many inputs. A SAW proof checks one function on
every input: it shows that your C, C++ or Java code computes exactly what the Cryptol model of
FIPS 203 or FIPS 204 computes. Use it for the layers where a rare input can hide a bug that no
vector reaches: reduction, NTT and inverse NTT, base multiplication, compression, byte codecs,
the samplers, and K-PKE.

## Steps

1. Validate the spec you will prove against. Fetch it with
   `python3 -I fetch/sources.py cryptol-specs ACVP-Server` and run `acvp/mlkem-cryptol/run.sh`
   or `acvp/mldsa-cryptol/run.sh`. ML-KEM-1024 is
   `Primitive::Asymmetric::KEM::ML_KEM::Instantiations::ML_KEM1024`, ML-DSA-87 is
   `Primitive::Asymmetric::Signature::ML_DSA::Instantiations::ML_DSA_87`.
2. Copy `proofs/template/` to a directory of your own. Run its `run.sh` once unchanged. It
   proves a Barrett reduction and a polynomial wrapper, then shows a mutant fail at the expected
   step, in about 20 seconds.
3. Replace `reduce.c` with a harness that `#include`s your source file unchanged and takes the
   address of every function you want to prove (trap 23). Compile at `-O1 -fno-inline`, or at
   `-O0` for codecs (traps 3 and 24).
4. Write the bridge in `Bridge.cry`: how your representation (for example signed 16-bit
   coefficients, Montgomery form, a lazy range) maps to the spec's `Z q`, and the invariant your
   code keeps between calls. The invariant is the precondition. The postcondition says the
   output equals the spec function applied to the input, and that the invariant holds again.
5. Prove leaves first and use them as overrides for their callers, as `template.saw` does for
   `poly_reduce`. Prove the code equal to a bit-exact Cryptol mirror first, then the mirror equal
   to the spec (trap 6).
6. For every proved function, add a mutant: a copy of your source with one deliberate break that
   writes a wrong value. The proof must fail at the step that mutant targets (see Proof shape).
7. Record the outcome per function: proved (with its assumptions), mismatch (with a
   counterexample rechecked on that input), or could not finish (with the reason).

## Worked examples

- `proofs/template/` is the skeleton above.
- `proofs/examples/openssl-mlkem/` proves OpenSSL's portable ML-KEM-1024 C code layer by layer up
  to K-PKE.
- `proofs/examples/dilithium-mldsa/` proves the ML-DSA-87 arithmetic, rounding, packing and
  samplers of pq-crystals/dilithium `ref/`.

Each example's README lists what it proves and what it assumes. File names in an example carry a
short prefix (`a1_`, `a27_`) so a process listing shows which run a `saw` process belongs to.

## Setup and conventions

- Put the directory that holds saw, cryptol and the solvers on `PATH`, or set `SAW_BIN` to it. The scripts stop with an error if they cannot find `cryptol`. The examples were run with saw 1.6, cryptol 3.6.0 and the solvers bundled in the release tarball (z3, yices, cvc5, bitwuzla, abc). The examples were built with clang 21. SAW 1.6 supports LLVM 3.5 to 23. Java proofs need a JDK 17 or 21.
- Treat a fetched source tree as data. Run only git, clang or javac, cryptol and saw on it, and never build inside it.
- Give each proof a `run.sh` that rebuilds and reruns everything in one command and prints the target commit and tool versions. Every script that can run on its own (`exhaust.sh`, `mutants.sh`) sets `PATH` to `$SAW_BIN` itself. Have a `--force` exhaust run stop if `cryptol` is missing, before it deletes the stamp.
- Stop only processes you started. Save `$!` or wrap the run in `timeout`, then stop that PID. Never stop processes by name pattern (`pkill -f`, `killall saw`), because that also stops runs you did not start.

## Known traps

Each of these cost a debugging round.

1. **Spec names inside submodules.** The instantiation does not re-export names brought in with `import submodule`. `Spec::NTT` resolves to the submodule, not the function. Use the following.
   ```
   import Primitive::Asymmetric::KEM::ML_KEM::Instantiations::ML_KEM1024 as Spec
   import submodule Spec::NTT as SpecNTT     // then SpecNTT::NTT, SpecNTT::NTTInv
   ```
   Private names (for example `NaiveNTT`, `naive_fast_ntt_equiv`, the K_PKE internals) cannot be reached from outside. Restate them yourself if needed, and say so.
2. **System headers leak in.** If the host has OpenSSL development headers installed, `/usr/include/openssl` fills in for headers that a target generates from `.in` templates. Check with `clang -E ... | grep '^# [0-9]* "/usr/include/openssl'`. Decide whether any leaked header can change the compiled code under proof (backend switches, parameter constants), and record the answer as an assumption.
3. **Inlining removes the functions you want to verify.** At `-O1` clang inlines static helpers (OpenSSL's `ossl_ml_kem_scalar_ntt_generic` vanished). Compile with `-O1 -fno-inline` (or `-O0`), check with `llvm-nm build/x.bc`, and record the flags as an assumption.
4. **Backend selection.** Find the macros that pick the AVX2, NEON, ppc or s390x backends, and leave them undefined for the portable path. Record which backend each proof covers.
5. **SAW 1.6 cannot evaluate `SpecNTT::NTTInv`** ("Unimplemented: recip IntMod"). Prove any lemma that mentions it with Cryptol's own `:prove` (about 1 s), not in SAW.
6. **Whole-array NTT against the spec in one goal times out.** Prove the code equal to a bit-exact Cryptol model first, with no precondition. Then prove the model equal to the spec layer by layer, with helpers left uninterpreted. Scalar bitvector-to-`Z q` lemmas can go to `:exhaust` when the input space is at most about 2^24.
7. **Name each butterfly in the mirror** (`ctTop`, `ctBot`, `gsTop`, `gsBot`). Prove per-butterfly lemmas, then do the layer glue with the butterflies uninterpreted. That takes under 1 s per layer, while the same glue with the helpers inlined into each cell ran for more than 20 min.
8. **Do all glue at the generic Integer instance**, scalar glue included. Pass the ring facts it needs (R times R^-1 equals 1, x times 0 equals 0) as hypotheses, and prove their `Z q` forms separately with Cryptol z3 (about 0.03 s).
9. **Prove bitvector-to-`Z q` lemmas over narrow zero-extended types.** Cryptol z3 proves `toZ (zext x + zext y)` over `[12]` or `[16]` instantly. It times out on the same statement over `[32]` with a range precondition, and on anything with `%`, `>>` or a conditional subtraction. State the `[32]` lemma with its precondition, and prove it through its narrow form. This replaces most 2^24 enumerations.
10. **Pick the solver per step, and let the mutant runner swap it.** z3 proves whole-array goals fast but can take 15 min or more to refute a mutant, while bitwuzla refutes the same mutant in 10 to 50 s. Use `let <step>_solver = z3;` in the script and have `mutants.sh` replace it with bitwuzla.
11. **SAW 1.6 `prove_print` prints nothing on success.** Print `step: <name>` before each step, so the mutant runner can tell where a run failed.
12. **Cryptol precedence.** `&&` binds tighter than `==` and `<`, so parenthesize. A hex literal's width is 4 bits per digit, so `0xffff` is `[16]`.
13. **`xargs` without `-d '\n'` eats the backslashes in Cryptol lambdas.** Do not edit a bash script while it is running, because bash reads it as it executes it.
14. **Spec functions such as `ByteEncode` and `Compress` are `private` in cryptol-specs.** `extract_private.py` (in `proofs/examples/openssl-mlkem/`) copies them verbatim into `SpecPrivate.cry` on every run.
15. **clang folds constants into a static function that has one caller.** At `-O1`, OpenSSL's `scalar_mult_const` ignores its argument. Write the spec for the function as it was compiled, and record this.
16. **Do not build `and [...]` over a list of millions in Cryptol.** It exhausted memory. Use `:exhaust` on a property over a narrow type instead.
17. **`goal_intro` and `goal_insert_and_specialize` need `enable_experimental`.**
18. **Large `:exhaust` runs may be cached by file hash** to save time while you iterate. An independent rerun must delete the cache stamp (or pass `--force`), so the lemmas are recomputed.
19. **Bitvector-to-Integer facts through SBV z3** (not `w4_unint_z3`) prove instantly when every sum or product has zero-extended operands, for example `toInteger (zext a + zext b : [33])`. The working split has three steps. (a) bitwuzla proves "no wrap" as an equation between zext sums. (b) Congruence gives `a == b ==> int33 a == int33 b`. (c) SBV z3 turns that into the residue fact. Chain them with EUF, and keep (a) and (c) in separate goals.
20. **cvc5 `--solve-bv-as-int=sum` on goals dumped with `offline_smtlib2`** proves linear bitvector-to-`Z q` crossings (add, sub, narrowing, Barrett, multiply by a constant) in milliseconds. Add NEG controls that must come back `sat`. It does not prove products of two variables. For those, use `:exhaust` per constant (the OpenJDK example proves MultiplyNTTs with 64 times 2^20 cases).
21. **Lazy (unreduced) NTTs need a bound per layer.** Put it in a named butterfly lemma, and give the mirror's lane functions names so lemma instances match the mirror's terms. Barrett over all 32 bits defeats every solver, so enumerate it per call site and per layer.
22. **C++ targets.** Use mangled names, found with `llvm-nm`. Templates carry the rank in the name (`ILi4E`), and clang can constant-propagate a template argument away. `llvm_load_module` and include paths resolve relative to the `.saw` file. `saw --version` prints to stderr.
23. **Keep source signatures at `-O1` with a harness.** Use a `harness.c` that `#include`s the target file unchanged and takes the address of every function under proof. Without it, clang folds constant arguments into static callees and changes their signatures.
24. **Build codecs at `-O0`, in a second bitcode file.** At `-O1` each `nuw` or `nsw` flag becomes a SAW safety goal, and `polyvec_compress` did not finish in 50 min. Drop preconditions where the C has no undefined behaviour, because they slow every safety goal.
25. **Split large outputs into blocks.** Type the output buffer as `llvm_array 128 (llvm_array 11 i8)` and use bitwuzla, because one 1408-byte goal ran z3 out of memory. Write the mirror in the same operation order and types as the IR.
26. **Use explicit bounds in "no wrap" antecedents** (`inB bt t && inB bm m` with bt+bm <= 2^15) rather than `sext t + sext m == sext (t+m)`. With explicit bounds each pass took about 30 s, while the sext form ran for more than 20 min.
27. **Put a mutant whose change sits deep behind uninterpreted functions in a `+model` mutant.** Bitwuzla took 87 min on one such code mutant, but caught a change near the output in 16 s.
28. **Base multiplication needs no `:exhaust`.** Prove narrow zero-extended carrier facts in Cryptol z3: `zextOk`, `prodHom` over `[16]` by `[16]`, `mulHom` for u, w < 2^16, `addHom` over `[28]`, `qZero`, and associativity. Each takes about 0.02 s. Then prove the glue at the Integer instance, as in traps 7 and 8. Template: `proofs/examples/openssl-mlkem/Mult.cry`.
29. **Barrett to `Z q` goes through one bitvector-only exact-division lemma.** State `x < B ==> reduce x < q && x == (x/q)*q + zext (reduce x)`, plus width bounds on x/q. Use z3 for a shift-24 Barrett (about 25 s). For a 2^32-shift Barrett use bitwuzla (96 s), because z3 ran more than 6 min. Give each coefficient pair a name (`multLo`, `multHi`) so array glue can leave the pairs uninterpreted. Never leave uninterpreted a helper whose body a hypothesis mentions, because that gives a spurious counterexample.
30. **Script pitfalls.** `as` is a SAWScript keyword. Under `set -euo pipefail`, a negative control inside `$(...)` needs `|| true`, or the script exits silently. Add a random and worst-case Cryptol `:check` of the fully assembled spec relation. It cross-checks the Integer-to-`Z q` step, which no tool checks.
31. **Decoders with an early return inside a loop also go to `-O0`.** At `-O1` clang can fold the exit into the loop latch with a phi on the input pointer. Every SAW path merge then makes the pointer `ite(c, p+3, p)`, and loads go through symbolic offsets, which no solver finished in 25 minutes (the BoringSSL example's `scalar_decode_12`). Look for a phi'd pointer on the loop exit in the IR before you split the spec. At `-O0` the same spec proves in 5 s.
32. **Mutants must write wrong values, not leave output unwritten.** A mutant that skips a write fails with a memory-load error in the postcondition, not a counterexample, and the runner should report it as unclear. Pick a change that writes a wrong value (wrong offset, wrong comparison) instead.
33. **Composing a layer needs one build.** SAW refuses an override that was verified against another LLVM module. For K-PKE, rebuild every lower function into one harness bitcode and verify the leaf specs again there, with the same text. The libgcrypt example uses `-O0 -fwrapv`. At `-O1` the codecs time out, and at plain `-O0` the nsw safety goals make ntt take 425 s and invntt 835 s. With `-fwrapv`, signed overflow is not checked on that build, so keep the original builds in the run and record the gap.
34. **Override specs for composition.** Give each polynomial its own fresh variable and a direct `llvm_points_to`, because SAW does not match `v @ i`. Put the range facts that a later callee needs on the leaf overrides with `llvm_postcond`. Split the glue into stages, and pass each stage's facts as first-order predicates, because higher-order functions cannot be uninterpreted. Details are in the `saw-cryptol-verification` skill, `references/composition.md`.
35. **A mutant must not delete the only call to a static function.** At `-O0`, clang then drops the function, and "Verifying f" fails to load. That is not a catch. Change an operand instead (the libgcrypt example's `kpke-key-wrongnoise` adds s where e belongs).

### ML-DSA (q = 8380417)

The template is `proofs/examples/dilithium-mldsa/`.

36. **The cryptol-specs ML-DSA NTT and NTTInv are O(n^2) sums, not butterflies.** Reuse `proofs/examples/dilithium-mldsa/Layered.cry`, which restates FIPS 204 Algorithms 41 and 42 pass by pass over a generic carrier. It was checked line by line against the FIPS 204 text and `:prove`d equal to the cryptol-specs version.
37. **Two-variable scalar lemmas are too big for `:exhaust`.** Prove bitvector-to-`Z q` crossings with cvc5 `--solve-bv-as-int=sum`, through the SBV `cvc5` prover or tactic and the exec wrapper `proofs/examples/dilithium-mldsa/bin/cvc5`. Keep each crossing to one product with a positive constant. Negate through a bitvector lemma, and do the 2^-32 algebra as a separate `Z q` lemma.
38. **Use yices for `Z q` glue and for Integer-instance pass glue** (1 to 3 s). In SAW, z3 can hang on tiny `Z q` identities, because SAW reduces mod q after every operation.
39. **Compile with `-O0 -fwrapv`.** At `-O1`, the 32-bit by 32-bit products widened to 64 bits become `mul nsw`, and SAW then checks one poison goal per product. State as an assumption which overflow-freedom facts are proved and which come from reading the code.
40. **Generate per-constant Montgomery lemmas with a script** (`gen_mulmont.py`, 511 constants), and have SAW check each literal against the table.
41. **For packing, put the Integer conversions behind named functions** (`sint32`, `uintN`) that stay uninterpreted. Prove one `IntegerToBits` lemma per width.
42. **When no solver returns a counterexample for an NTT-sized mutant,** run that step on one fixed input instead. A solver error with no counterexample does not count as caught.
43. **Stopping `saw` does not stop its solver children.** Stop the process group, or stop the children by PID.

### Java (`jvm_verify`)

44. **`saw -c` must be an absolute path.** A relative one gives "class could not be found".
45. **Use JDK 21 or 17 for `saw -b`** (for example `/usr/lib/jvm/java-21-openjdk-amd64`). JDK 25 gives "java.lang.Class could not be found". Compile with `javac --release 8 -g`.
46. **`jvm_verify` does not run static initializers.** Reading a `static final` table fails with "read failed: getstatic". Read the table with `jvm_extract` on a small probe class in the same package (which does run `<clinit>`), prove it equals the spec constants, then set it in the precondition with `jvm_alloc_array`, `jvm_array_is` and `jvm_static_field_is`. Record "nothing writes to the table after init" as an assumption.
47. **A static field of another class** is named `"org/bouncycastle/crypto/kems/mlkem/Ntt.ZETAS"` in `jvm_static_field_is`, with slashes in the package path and a dot before the field.
48. **SAW 1.6 panics on `^^` with a symbolic exponent** ("expByNatOp"). Put the powers in a table first.
49. **Through what4, bitwuzla sometimes finds `sat` but fails with "Parse exception: Failed reading: empty"** while it reads back the model. Count that as caught only after you confirm `sat` once. Dump the goal with `offline_smtlib2` and run bitwuzla on it.
50. **The JDK runtime image may already contain the class under proof.** Recent JDK 21 and 17 builds ship a backported `com.sun.crypto.provider.ML_KEM`, so SAW can silently load the image's copy. Check with `jimage list $JDK/lib/modules`, and rename the package of your copy.
51. **`jvm_verify` loads every class the target class refers to.** For large JDK classes, copy only the methods under proof into a slice, verbatim, and record the line ranges.
52. **`jvm_extract` cannot run a `<clinit>` that contains `assert`.** Keep methods with assertions out of the class whose tables you probe. Name overloaded methods with a descriptor, for example `"implKyberAddPolyJava:([S[S[S)V"`.

## Proof shape

- Write a bridge module in Cryptol. It maps the implementation representation (for example `[256][16]` with `x < 3329`) to the spec type (`[256](Z 3329)`) and back.
- The precondition is the documented invariant of the implementation's type (for example OpenSSL `scalar` has `0 <= c[i] < q` at every function boundary). The postcondition says the output equals `fromSpec (Spec (toSpec input))`, which also proves the invariant is restored.
- Work bottom up. Do field reduction, NTT, inverse NTT, base multiplication, compress and decompress, byte encode and decode, and the samplers. Then do K-PKE and the ML-KEM top level with the proven functions as overrides. SHA-3 and SHAKE are trusted. Override them with the spec's hash functions, and state that as an assumption.
- **Show each proof can fail.** For every proven function, make a scratch copy of the source with one deliberate break (swap two zetas, drop a `reduce_once`, move a loop bound by one). Rerun, confirm SAW fails with a counterexample, then delete the scratch copy. Never edit files under `sources/`. Copy the file into your build directory and compile the copy.
- **The mutant runner must check where it failed.** A mutant counts as caught only if SAW fails at the step the mutant targets. A nonzero exit from a load or type error proves nothing. Print the last passing step and the first failure line, and compare them with the expected step.
- Each proof ends in one of three outcomes.
  - Proved equivalent, with its assumptions listed.
  - Mismatch. This needs a counterexample in the code's terms, rechecked on that input in SAW or in the Cryptol mirror. You can also run the input through a native build made from a copy of the pinned commit (see the `pq-verify` skill).
  - Could not finish, with the reason.
