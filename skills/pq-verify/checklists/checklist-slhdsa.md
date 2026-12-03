# SLH-DSA (FIPS 205) screening checklist

Use this checklist to screen an SLH-DSA implementation by reading its code. Each marker shows a value that differs between FIPS 205 and earlier SPHINCS+ versions, or a check FIPS 205 requires. Then confirm each suspect with a concrete test. Write the result in the format of `TEMPLATE.md`.

Tie every result to the commit SHA you screened. A result is one of three things. It is proved equal, or a mismatch with a counterexample, or it could not finish. Passing ACVP is "tested, no mismatch found", not "proved equal".

## Spec text

`$PQ_VERIFY_REFS/fips205.txt` comes from `NIST.FIPS.205.pdf` through `pdftotext -layout` (run `fetch/refs.sh`). Key lines are listed below.

| part | lines |
|---|---|
| §3.1 key checks | 695-700 |
| §3.1 no floating point | 702 |
| Alg 4 base_2b | 1018 |
| Alg 5-8 WOTS+ | 1097-1234 |
| Alg 9-11 XMSS | 1314-1419 |
| Alg 12-13 hypertree | 1501-1546 |
| Alg 14-17 FORS | 1607-1730 |
| Alg 18 slh_keygen_internal | 1830 |
| Alg 19 slh_sign_internal | 1865 |
| Alg 20 slh_verify_internal | 1931 |
| Alg 22-25 external functions | 2077-2191 |
| Table 2 parameter sets | 2241 |
| SHAKE instantiation | 2311 |
| SHA2 for category 1 | 2374 |
| SHA2 for categories 3 and 5 | 2395 |
| Table 3 compressed ADRS | 2356 |
| Appendix A, differences from SPHINCS+ | 2563 |
| Appendix A.1, changes from the initial public draft | 2588 |

## Version labels

| label | meaning |
|---|---|
| `final` | FIPS 205 as published in 2024-08. |
| `ipd` | The initial public draft of FIPS 205 (2023-08). It has no M′ prefix and no ctx. |
| `v3.1` | SPHINCS+ round 3.1. |
| `round3` | SPHINCS+ round 3 (2020). |
| `mixed` | The markers disagree. |
| `unclear` | The markers were not found. Say what you searched for. |

## Version markers

| id | final | ipd | v3.1 | round3 |
|---|---|---|---|---|
| S1 | PRF(PK.seed, SK.seed, ADRS) takes PK.seed as an input. For SHAKE it is SHAKE256(PK.seed ‖ ADRS ‖ SK.seed) | same | same | PRF(SK.seed, ADRS), no PK.seed |
| S2 | WOTS+ and FORS secret values use address types WOTS_PRF = 5 and FORS_PRF = 6 | same | same | no such types. The WOTS_HASH and FORS_TREE addresses are reused |
| S3 | SHA2 with n=24 or n=32 uses SHA-512 for H_msg, PRF_msg (HMAC-SHA-512), H and T_l, with toByte(0, 128-n) padding. It uses SHA-256 for F and PRF, with 64-n padding. SHA2 with n=16 uses SHA-256 everywhere | same | same | SHA-256 everywhere |
| S4 | SHA2 H_msg = MGF1-SHA-x(R ‖ PK.seed ‖ SHA-x(R ‖ PK.seed ‖ PK.root ‖ M), m) | same | same | the MGF1 seed is SHA-x(...) only |
| S5 | Digest split (Alg 19 lines 6-10). md is the first ⌈k×a/8⌉ bytes. idx_tree = toInt(next ⌈(h-h/d)/8⌉ bytes) mod 2^(h-h/d). idx_leaf = toInt(next ⌈h/(8d)⌉ bytes) mod 2^(h/d) | same | same | different bit extraction (Appendix A) |
| S6 | FORS indices = base_2b(md, a, k) (Alg 4, MSB first within each byte; Alg 16 line 2; Alg 17) | same | same | the round 3 reference `message_to_indices` is not compatible (Appendix A) |
| S7 | Pure signing uses M′ = 0x00 ‖ len(ctx) ‖ ctx ‖ M. HashSLH-DSA uses M′ = 0x01 ‖ len(ctx) ‖ ctx ‖ OID (11-byte DER) ‖ PH(M). PH with SHAKE128 outputs 256 bits and with SHAKE256 outputs 512 bits | M′ = M, no ctx (Appendix A.1) | M′ = M | M′ = M |
| S8 | Deterministic signing sets opt_rand = PK.seed. Hedged signing uses addrnd, n random bytes. R = PRF_msg(SK.prf, opt_rand, M′) | same | same (optrand) | same |
| S9 | SHAKE uses the 32-byte ADRS with a 12-byte tree address (Table 1, line 940). SHA2 uses the 22-byte ADRSc = ADRS[3] ‖ ADRS[8:16] ‖ ADRS[19] ‖ ADRS[20:32] (Table 3) | same | same | same |
| S10 | Table 2 gives (n,h,d,h′,a,k,lg_w,m) as 128s (16,63,7,9,12,14,4,30), 128f (16,66,22,3,6,33,4,34), 192s (24,63,7,9,14,17,4,39), 192f (24,66,22,3,8,33,4,42), 256s (32,64,8,8,14,22,4,47), 256f (32,68,17,4,9,35,4,49). Signature sizes are 7856, 17088, 16224, 35664, 29792 and 49856 bytes. pk is 2n bytes and sk 4n bytes | | | round 3 has 36 sets, including "robust". FIPS 205 approves only "simple" |
| S11 | Keygen (Alg 18) sets PK.root = xmss_node(SK.seed, 0, h′, PK.seed, ADRS with layer d-1). SK = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root. PK = PK.seed ‖ PK.root | | | |

## Input checks and API behaviour

Record these separately from the version label.

- V1 verify rejects a signature whose length is not (1 + k(1+a) + h + d×len)×n (Alg 20 lines 1-3). A verifier that accepts a longer signature with extra bytes at the end, or reads past a short one, differs from the spec.
- V2 a ctx longer than 255 bytes. slh_sign and hash_slh_sign return an error. slh_verify and hash_slh_verify return false (Alg 22-25 line 1).
- V3 public key length 2n where public-key validation is required, and private key length 4n (fips205.txt:695-700). A missing length check that the API leaves to callers is a `missing-check` row, not a mismatch.
- V4 HashSLH-DSA OIDs and PH output lengths match Alg 23 lines 10-20 exactly. SHA-256 ends in ...0201, SHA-512 in ...0203, SHAKE128 in ...020B with a 256-bit output, and SHAKE256 in ...020C with a 512-bit output. Note which other PH functions the API accepts (SHA-224, SHA-384, SHA-512/224, SHA-512/256, SHA3-*). ACVP tests them.
- V5 extra checks that FIPS 205 does not require, which reject inputs the spec accepts. Examples are rejecting an empty message, rejecting a pre-hash shorter than 8n bits (§10.2 says "needs to", which is a policy, not a "shall"), or a verifier that recomputes something from the private key.
- V6 API flags that skip the M′ prefix, or that let the caller pass M′ directly, expose the internal interface. Record this as an API note.
- V7 floating point. FIPS 205 §3.1 forbids floating-point arithmetic (fips205.txt:702). Note any `float` or `double`, or `ceil()` on floating-point values, in the parameter computation.

## Header lines for this checklist

Put these lines under the block header of `TEMPLATE.md`:

```
SLH-DSA present: <yes, own code | yes, copied from <origin> (evidence) | no (what the matching files are)>
SLH-DSA version: <label>   Parameter sets: <list>   Interfaces: <pure / pre-hash / internal / deterministic / hedged>
```

## Confirming a suspect

- ACVP vectors. `python3 -I fetch/sources.py ACVP-Server` fetches usnistgov/ACVP-Server into `$PQ_VERIFY_SOURCES/ACVP-Server/` (set `PQ_VERIFY_SOURCES` to use another directory). It has SLH-DSA keyGen, sigGen and sigVer vectors for all 12 parameter sets. `acvp/acvp_slh.py` loads the cases.
- Reference oracle. `oracles/slhdsa/oracle.py` is a FIPS 205 command-line oracle. Use it for the expected result of inputs that ACVP does not cover, such as a signature with one extra byte at the end (V1), a ctx of 256 bytes (V2), or a pre-hash function outside Alg 23 (V4).
- Differential tests. Start from `difftest/` to feed the same inputs to your implementation and to the oracle, and compare the outputs.

Every "value found" cites a file:line you read. Name the implementation's own KAT or ACVP test files and say which version they look like.
