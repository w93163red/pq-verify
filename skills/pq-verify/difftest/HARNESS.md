# Adapter protocol

`difftest/run.sh` talks to the library under test through a harness (also called the adapter
here): a small program that calls the library's public API. The adapter does no checking. It computes what it is asked and prints
the answer. `run.sh` supplies the inputs, compares the answers with the expected values, and
runs the negative controls.

## Transport

- `run.sh` starts the adapter once, as `bash -c "$ADAPTER"`, and writes all requests to its
  stdin, one per line.
- The adapter writes exactly one line to stdout for every request, in the same order, and exits
  with status 0 at end of input. A missing or extra line, or a nonzero exit, fails the run.
- stderr is free for your own logging.

## Request line

Three tab-separated fields:

```
<op> TAB <param> TAB <name>=<value>,<name>=<value>,...
```

- `op` names the scheme and the operation, for example `mlkem.decaps`. The table below lists
  every op.
- `param` is the parameter-set name as NIST ACVP spells it: `ML-KEM-768`, `ML-DSA-87`,
  `SLH-DSA-SHAKE-128f`, `LMS_SHA256_M24_H5/LMOTS_SHA256_N24_W1`, `XMSSMT-SHA2_20/4_256`.
- Arguments are hex strings, upper or lower case. A hex value may be empty, for example an empty
  message or context. The words `iface` and `ph` are plain text, not hex.

## Response line

| Response | When |
|---|---|
| hex | The output of a generation op. Where an op returns two values, print them concatenated in the order the table gives. Case does not matter. |
| `1` or `0` | The verdict of a verify or check op. Print `0` for every kind of rejection by the library (false, an error code, an exception, a parse failure, an input of the wrong length that the API refuses). |
| `REJECTED <message>` | The library refused a generation op (an error code or exception from the library). This is the right answer when the case expects `REJECT`, and a FAIL otherwise. |
| `UNSUPPORTED <reason>` | The API cannot even receive this request: a parameter set or interface it lacks, or an input it has no way to take (for example a wrong-length key for an API that takes fixed-size buffers with no length). If the API takes the input and refuses it, that is `0` or `REJECTED`, not UNSUPPORTED. The case counts as SKIP, not PASS. |
| `ERROR <message>` | The harness itself failed (bad arguments, a hook not called as expected). Always a FAIL, and always investigated as a harness problem first. |

Expected values: hex, `1` or `0`, or `REJECT`, which means the standard requires the operation to
fail on this input. `REJECT` works for every generation op (keygen, encaps, decaps, sign); for
verify and check ops the expected refusal is `0`. The case generator emits `REJECT` for signing
with a context longer than 255 bytes (FIPS 204 Algorithm 2, FIPS 205 Algorithm 22); use it in
hand-made cases for any other input the standard says must fail. A `REJECT` case passes only on
`REJECTED`.

## Operations

| op | arguments | response |
|---|---|---|
| `mlkem.keygen` | `d`, `z` (32 bytes each) | ek then dk (FIPS 203 Algorithm 16, ML-KEM.KeyGen_internal) |
| `mlkem.encaps` | `ek`, `m` (32 bytes) | c then K (Algorithm 17, Encaps_internal with randomness m) |
| `mlkem.decaps` | `dk`, `c` | K (Algorithm 18, including implicit rejection) |
| `mlkem.ekcheck` | `ek` | 1 if the FIPS 203 section 7.2 input check accepts ek (length and modulus) |
| `mlkem.dkcheck` | `dk` | 1 if the section 7.3 input check accepts dk (length and the H(ek) check) |
| `mlkem.ctcheck` | `dk`, `c` | 1 if Decaps accepts a ciphertext of this length (section 7.3: a wrong length must be rejected) |
| `mldsa.keygen` | `seed` (32 bytes) | pk then sk (FIPS 204 Algorithm 6, KeyGen_internal) |
| `mldsa.sign` | `sk`, `msg`, `ctx`, `iface`, `ph`, `rnd` | signature. `rnd` empty means deterministic (rnd = 0^256); otherwise use it as the 32-byte rnd |
| `mldsa.verify` | `pk`, `msg`, `sig`, `ctx`, `iface`, `ph` | 1 or 0 |
| `slhdsa.keygen` | `sk_seed`, `sk_prf`, `pk_seed` | pk then sk (FIPS 205 Algorithm 18, slh_keygen_internal) |
| `slhdsa.sign` | `sk`, `msg`, `ctx`, `iface`, `ph`, `addrnd` | signature. `addrnd` empty means deterministic (opt_rand = PK.seed) |
| `slhdsa.verify` | `pk`, `msg`, `sig`, `ctx`, `iface`, `ph` | 1 or 0 |
| `lms.keygen` | `I` (16 bytes), `seed` | the LMS public key (RFC 8554 Appendix A derivation from I and SEED) |
| `lms.verify` | `pk`, `msg`, `sig` (single-tree LMS) | 1 or 0 |
| `hss.verify` | `pk`, `msg`, `sig` (HSS, RFC 8554 section 6) | 1 or 0 |
| `xmss.verify` | `pk`, `msg`, `sig` (XMSS or XMSS^MT, by `param`) | 1 or 0 |

Interface words for ML-DSA and SLH-DSA:

- `iface=external` is the signing API users call (FIPS 204 Algorithms 2 and 3, FIPS 205
  Algorithms 22 and 24), with the context string `ctx`.
- `iface=internal` is the internal function on the raw message (FIPS 204 Sign_internal and
  Verify_internal, FIPS 205 slh_sign_internal and slh_verify_internal). `ctx` is empty.
- `ph` is empty for pure signing. Otherwise it names the pre-hash function as ACVP does (for
  example `SHA2-256`, `SHAKE-128`), for HashML-DSA and HashSLH-DSA.

## Mapping ops to the library's API

- When the signing API draws its randomness internally, with no parameter and no documented
  hook, the protocol cannot compare signatures byte for byte. Sign through the public API in a
  separate script, and have the validated oracle verify every signature (and reject it for a
  changed message). Report signing as checked for validity, not for equality.
- Pass keys, signatures and ciphertexts to the library as the bytes you received, through the
  library's own parsing function (for example `deserialize`, `from_bytes`, `load`). Never split
  them into fields in the harness and build the library's objects from the pieces: the length
  and typecode checks the test is looking for live in that parsing function.
- Use the public API that users call. If the library has no separate check function, map the
  check ops to the operation that performs the check: `mlkem.ekcheck` is 1 if encapsulation
  with that ek does not fail, `mlkem.dkcheck` is 1 if decapsulation with that dk and an
  all-zero ciphertext of the right length does not fail, `mlkem.ctcheck` is 1 if decapsulation
  with that dk and c does not fail. Say which mapping you used.
- Deterministic inputs (the ML-KEM seed d, z and randomness m, the ML-DSA rnd, the SLH-DSA
  opt_rand) often enter through a seed-taking function or a randomness hook. A hook the library
  documents or its own tests use (for example a replaceable `random_bytes`) counts as public.
  Make the harness check that the hook was called exactly as expected (once, with the expected
  length), and name the hook in the report. If the only way in is a private function, ask the
  user, or answer UNSUPPORTED.
- Import or link the code from `$PQV_TARGET` (the clean copy), at the package root the build
  uses, for example `$PQV_TARGET/src` for a Python `src/` layout.
- A harness bug must never look like a library verdict. Print `ERROR harness: <message>` when
  the harness itself fails (bad arguments, a missing hook call), so it counts as FAIL and is
  investigated, not as a rejection.
- Check that every required argument is present before you call the library. Do not catch
  `KeyError` (or the language's equivalent) around the library call to detect a missing
  argument: an error of that type raised inside the library, such as a parameter-table lookup,
  would then be reported as a harness error instead of the library's answer.

## Writing the harness

1. Start from the example closest to the repository's language:
   - `adapters/python/adapter.py` answers with this repository's oracles.
   - `adapters/c-openssl/adapter.c` answers with OpenSSL 3.5's libcrypto.
   - `adapters/go-stdlib/main.go` answers with Go's crypto/mlkem and crypto/mldsa.
   Each one runs out of the box, so you can see a full PASS before changing anything.
2. Keep the line loop and replace each operation with a call into the library's public API,
   the one its users call. If the library only exposes a randomized API, look for its
   test or derandomized entry points (a seed-based keygen, an encapsulation that takes m), or
   answer UNSUPPORTED for that op.
3. Answer UNSUPPORTED rather than guess. Write down which ops and groups were skipped. Those were
   not tested.
4. Catch every error and turn it into an answer: `0` for verify and check ops, `REJECTED` when
   the library refuses a generation op, `ERROR` only for faults in the harness itself. The adapter must not stop on a bad input, because malformed inputs are part of the
   test.
5. Run `ADAPTER='<harness command>' difftest/run.sh <scheme>`. A FAIL is a suspect. Check the
   adapter first (argument order, hex decoding, interface, parameter set) before you suspect
   the library. The adapter examples needed exactly that kind of fix while they were written.
