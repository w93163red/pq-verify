# ML-KEM and ML-DSA screening checklist

Use this checklist to screen an ML-KEM (FIPS 203) or ML-DSA (FIPS 204) implementation by reading its code. Each marker shows a value that differs between the final standard and earlier versions, or an input check the final standard requires. The tables use ML-KEM-1024 and ML-DSA-87 sizes. For other parameter sets, take the sizes from FIPS 203 Table 2 and Table 3, or FIPS 204 Table 1 and Table 2. Then confirm each suspect with a concrete test. Write the result in the format of `TEMPLATE.md`.

## Spec texts

`fetch/refs.sh` puts the texts in `$PQ_VERIFY_REFS/`. Read them for exact wording.

- FIPS 203 final, `$PQ_VERIFY_REFS/fips203.txt`. Appendix C (line 2409) lists the differences from Kyber round 3 and from the initial public draft. K-PKE.KeyGen (Alg 13) is at line 1646 and K-PKE.Encrypt (Alg 14) at line 1712. The input checks are in §7.2 (line 2023) and §7.3 (line 2068).
- FIPS 204 final, `$PQ_VERIFY_REFS/fips204.txt`. Appendix D (line 2851) lists the differences from Dilithium round 3, Dilithium 3.1 and the initial public draft. Alg 2 is at line 1166, Alg 3 at 1193, Alg 4 and Alg 5 at 1269 and 1319, Alg 6 at 1410, Alg 7 at 1500, Alg 8 at 1600, Alg 21 HintBitUnpack at 1841, Alg 29 SampleInBall at 2020 and Alg 34 ExpandMask at 2139.

## Version labels

| label | meaning |
|---|---|
| `final` | FIPS 203 or FIPS 204 as published in 2024-08. |
| `ipd` | The initial public draft of FIPS 203 or FIPS 204 (2023-08). |
| `round3` | Kyber round 3 or Dilithium round 3. |
| `v3.1` | Dilithium 3.1. |
| `mixed` | The markers disagree. |
| `unclear` | The markers were not found. Say what you searched for. |

## ML-KEM markers (FIPS 203)

| id | final | ipd | round3 |
|---|---|---|---|
| K1 | K-PKE.KeyGen line 1 is (ρ,σ) ← G(d ‖ k). The input is 33 bytes, and for ML-KEM-1024 the last byte is 4 | G(d), 32 bytes | G(d), 32 bytes |
| K2 | Matrix entry Â[i,j] ← SampleNTT(ρ ‖ j ‖ i). Byte 32 of the XOF input is the column j and byte 33 is the row i. KeyGen computes t̂ = Â∘ŝ + ê. Encrypt uses Âᵀ | indices swapped, SampleNTT(ρ ‖ i ‖ j) (Appendix C.2) | same as final |
| K3 | Encaps has no m ← H(m) step. (K, r) ← G(m ‖ H(ek)), and K is the output | same as final | m ← H(m) first, and K = KDF(K̄ ‖ H(c)) |
| K4 | The Decaps rejection key is K̄ ← J(z ‖ c) = SHAKE256(z ‖ c, 32 bytes). Decaps returns K′ if c = c′, else K̄ | same as final | KDF(z ‖ H(c)) |
| K5 | The shared secret is exactly 32 bytes | same as final | variable length |
| K6 | ML-KEM-1024 parameters are k=4, η1=2, η2=2, du=11, dv=5. ek is 1568 bytes, dk 3168 and ct 1568 | | |

## ML-KEM input checks

Record these separately from the version label. If the API leaves a check to the caller and does not claim to do it, a missing check is a `missing-check` row, not a mismatch.

- I1 encapsulation key type check. The ek length is 1568 bytes (§7.2).
- I2 encapsulation key modulus check. ByteEncode12(ByteDecode12(ek[0:1536])) must equal ek[0:1536], so every 12-bit field is less than q (§7.2). Read the loop bound and check that it covers all k polynomials. The ACVP encapsulationKeyCheck invalid vectors may put the bad field only in polynomial 0, so passing ACVP does not show that polynomials 1 to k-1 are checked.
- I3 ciphertext length 1568 at Decaps. FIPS 203 §7.3 (fips203.txt:2090-2091) makes this the one check that must run on every Decaps call. The ek and dk checks may be assured by other means. So a missing I3 is a mismatch. A missing I2 or I5, with no claim and no caller-facing check, is a `missing-check` row.
- I4 decapsulation key length 3168 bytes (§7.3).
- I5 decapsulation key hash check. H(dk[1536:3104]) must equal dk[3104:3136] (§7.3).
- I6 Decaps with a dk whose 12-bit fields in s, or in the embedded ek, are greater than or equal to q, while H(ek) still matches. FIPS 203 Alg 6 reduces mod q and §7.3 does not reject this dk, so Decaps must still return a 32-byte key. A decoder that fails or asserts on this dk differs from the spec.

## ML-DSA markers (FIPS 204)

| id | final | ipd | v3.1 / round3 |
|---|---|---|---|
| D1 | KeyGen_internal line 1 is (ρ, ρ′, K) ← H(ξ ‖ IntegerToBytes(k,1) ‖ IntegerToBytes(ℓ,1), 128). For ML-DSA-87 the input is ξ ‖ 0x08 ‖ 0x07 | H(ξ, 128) without k and ℓ | different seed expansion |
| D2 | tr ← H(pk, 64) is 64 bytes | 64 bytes | v3.1 uses 32 bytes and round3 uses 48 bytes |
| D3 | ML-DSA.Sign uses M′ = 0x00 ‖ len(ctx) ‖ ctx ‖ M, with len(ctx) ≤ 255 or an error. HashML-DSA uses M′ = 0x01 ‖ len(ctx) ‖ ctx ‖ OID ‖ PH(M). Then μ ← H(tr ‖ M′, 64) | μ ← H(tr ‖ M, 64), with no prefix and no ctx | μ = H(tr ‖ M) |
| D4 | ρ″ ← H(K ‖ rnd ‖ μ, 64). rnd is 32 bytes, random or 32 zero bytes for the deterministic variant | same as final | ρ′ = H(K ‖ μ) for the deterministic variant, or 64 random bytes |
| D5 | c̃ is λ/4 = 64 bytes for ML-DSA-87 | 64 bytes | 32 bytes |
| D6 | SampleInBall absorbs all 64 bytes of c̃ | only the first 32 bytes of c̃ | 32-byte c̃ |
| D7 | ExpandMask computes v ← H(ρ″ ‖ IntegerToBytes(κ + r, 2), 32c) for each r. The polynomial is BitUnpack of v from its first byte, so the output is taken from the beginning | output bits taken at an offset (Appendix D.3) | one stream per polynomial with a nonce |
| D8 | HintBitUnpack (Alg 21) rejects malformed hints. Per-polynomial counts never decrease and are at most ω. Indices within each polynomial are strictly increasing. All unused index bytes are zero | the check was omitted (Appendix D.2) | the round 3 reference code has a check; compare it with Alg 21 |
| D9 | Verify rejects when ‖z‖∞ ≥ γ1 - β, when HintBitUnpack fails, and when c̃ ≠ c̃′. For ML-DSA-87, pk is 2592 bytes and sig 4627 bytes | | |
| D10 | ML-DSA-87 parameters are q=8380417, d=13, τ=60, λ=256, γ1=2^19, γ2=(q-1)/32, k=8, ℓ=7, η=2, β=120, ω=75. sk is 4896 bytes | | |

D8 matters most. Without it, Verify accepts signatures that FIPS 204 rejects. The input-output behaviour of Verify then differs from the spec, so a missing or weaker D8 is a suspected mismatch. To confirm it, take a valid signature, change the hint encoding so that Alg 21 returns ⊥ (for example, make two indices in one polynomial equal, or set an unused index byte to a nonzero value), and check that Verify returns false.

## Header lines for this checklist

Put these lines under the block header of `TEMPLATE.md`:

```
KEM version: <label or n/a>   DSA version: <label or n/a>
Parameter sets: <list>   Interfaces: <keygen from seed / encaps with given m / internal sign / pre-hash / ...>
```

## Confirming a suspect

- ACVP vectors. `python3 -I fetch/sources.py ACVP-Server` fetches usnistgov/ACVP-Server into `$PQ_VERIFY_SOURCES/ACVP-Server/` (set `PQ_VERIFY_SOURCES` to use another directory). The ML-KEM keyGen and encapDecap files and the ML-DSA keyGen, sigGen and sigVer files cover K1 to K6 and D1 to D10 for an API that accepts the seeds and randomness as inputs.
- Cryptol spec checks. `acvp/mlkem-cryptol/run.sh` and `acvp/mldsa-cryptol/run.sh` run the Cryptol specs against the ACVP vectors. Use the specs as the expected value for a crafted input that ACVP does not cover, such as an I6 dk or a D8 hint.
- Differential tests. Start from `difftest/` to feed the same inputs to your implementation and to a reference, and compare the outputs.
- Input checks need crafted inputs. For I2, set one 12-bit field to q in each polynomial in turn. For I3, pass a ciphertext one byte short and one byte long. For I5, flip one bit of the stored H(ek).

Every "value found" cites a file:line you read. If the implementation has its own KAT or ACVP test files, name them and say which version they look like, for example from the file names or a comment that cites "FIPS 203 final" or "ipd".
