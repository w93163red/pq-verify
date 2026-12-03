# Large moduli (q around 2^23, as in ML-DSA)

The techniques below worked for pq-crystals dilithium `ref/`, q = 8380417. Worked example: `proofs/examples/dilithium-mldsa/`.

- **Some spec transforms are written as O(n^2) sums.** Restate them pass by pass over a generic ring carrier. Check the restatement line by line against the FIPS text, then `:prove` it equal to the spec with Cryptol w4-z3. This takes about 10 s. The Dilithium example's `Layered.cry` does this for FIPS 204 Algorithms 41 and 42.
- **Two-variable scalar lemmas are too large for `:exhaust`.** Prove each bitvector-to-`Z q` crossing with cvc5 `--solve-bv-as-int=sum` through the SBV backend, using the `cvc5` prover in Cryptol or the tactic in SAW.
  - Write a `#!/bin/sh` wrapper that runs `exec "$CVC5_REAL" --solve-bv-as-int=sum "$@"` (the Dilithium example's `bin/cvc5`). The wrapper must use exec, because SBV gives the solver 5 s to start. If the same run also uses `w4_unint_cvc5`, do not put the wrapper on PATH, because the what4 route then gets the flag too and breaks. Point only SBV at it with `export SBV_CVC5=<dir>/cvc5`.
  - The same route closes `nuw nsw` poison goals at `-O1`. In a Nettle proof, clang marked `INV2*(a+b)` as `mul nuw nsw` and what4 distributed the product. z3, yices, bitwuzla and abc each ran past 60 s, and `unint_cvc5` took 0.02 s. Tag those postconditions with `llvm_setup_with_tag` and pick the solver per goal with `goal_has_tags`, so the other goals stay on their usual solver.
  - Keep each crossing to one product with a positive constant. Do negation as a separate bitvector lemma. Do the 2^-32 algebra as a separate `Z q` lemma.
  - The what4 (`w4_*`) routes encode bitvector-to-integer as bit sums, so this flag helps only on the SBV route.
- **Use yices for `Z q` identities and for Integer-instance pass glue inside SAW.** It takes 1 to 3 s per pass. SAW reduces mod q after every operation, which can make z3 hang on small identities.
- **Compile with `-O0 -fwrapv`.** At `-O1`, clang marks the widening products `mul nsw`, and SAW then checks one poison goal per product. Record which overflow-freedom facts the bound lemmas prove and which you only checked by reading the code.
- **Generate the per-constant Montgomery lemmas with a script** that writes the literals in (the Dilithium example's `gen_mulmont.py`). ML-DSA has 511 such constants. Have SAW check each literal against the code's table.
- **Packing.** Put `toSignedInteger` and the unsigned conversions behind named functions and keep them uninterpreted in the glue. Prove one `IntegerToBits` lemma per width.
- **Mutants of NTT-sized goals.** If no solver returns a counterexample in reasonable time, run that step on one fixed input. Never count a solver error as a caught mutant.
- **Stopping `saw` leaves its solver processes running.** Stop the process group, or stop the children by PID.
