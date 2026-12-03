# LMS/HSS and XMSS/XMSS^MT (SP 800-208) screening checklist

Use this checklist to screen an implementation of the stateful hash-based signatures of NIST SP 800-208 by reading its code. These are LMS/HSS (RFC 8554) and XMSS/XMSS^MT (RFC 8391), with the parameter sets and changes SP 800-208 adds. The checklist helps you decide whether the code matches the spec and where to point a native test. Write the result in the format of `TEMPLATE.md`.

Tie every result to the commit SHA you screened. A result is one of three things. It is proved equal, or a mismatch with a counterexample, or it could not finish. Passing ACVP or agreeing with an oracle is "tested, no mismatch found", not "proved equal".

Scope note. SP 800-208 validates key generation and signing only inside hardware modules (sp:1670-1675) and forbids private-key export (sp:1677-1683). This checklist judges the algorithm, not module conformance. Do not report "software library" or "exports the key" as a mismatch.

## Spec texts and key lines

`fetch/refs.sh` puts the texts in `$PQ_VERIFY_REFS/`. Cite them as `sp:<line>` (`$PQ_VERIFY_REFS/sp800-208.txt`), `rfc8554:<line>` (`$PQ_VERIFY_REFS/rfc8554.txt`) and `rfc8391:<line>` (`$PQ_VERIFY_REFS/rfc8391.txt`). The PDF text has a wide left margin. Read it with `awk 'NR>=a && NR<=b {sub(/^ +/,""); print NR": "$0}'`. In Python, split on `'\n'`, not `splitlines()`, because the RFCs contain form feeds and `splitlines()` shifts the line numbers.

SP 800-208 (`sp`):

| part | lines |
|---|---|
| Meaning of "shall" | 139-140 |
| Hash symbols SHA-256/192, SHAKE256/256, SHAKE256/192, T192 | 516-528 |
| Meaning of w in LMS (bits) and XMSS (chain length) | 535-541, 639-642 |
| SEED means different things in LMS and XMSS | 579-582 |
| LMS rules (same hash for LMS and LM-OTS, h in {5,10,15,20,25}) | 849-851 |
| HSS rules (same hash at every level, same sets within a level) | 857-862 |
| LMS identifiers printed as "TBD" | 869-873, 2010-2013 |
| LMS Tables 1-8 | 879-1025 |
| XMSS approved hashes | 1036-1040 |
| RFC 8391 SHAKE128, SHAKE256 (n=64) and SHA-512 sets not approved | 1084-1085 |
| Table 9 WOTS+ | 1049-1059 |
| Tables 10-11 and PRFkeygen for SHA-256 | 1073-1120 |
| Tables 12-13 and SHA-256/192 functions | 1127-1175 |
| Tables 14-15 and SHAKE256/256 functions | 1182-1230 |
| Tables 16-17 and SHAKE256/192 functions | 1237-1285 |
| LMS random generation | 1302-1324 |
| XMSS random generation and PRFkeygen key derivation | 1326-1344 |
| One SK_PRF per module | 1450-1456 |
| Algorithm 10′ (XMSS′_keyGen) | 1471-1557 |
| Algorithm 12′ (XMSS′_sign) | 1559-1587 |
| Conformance (state update before export, one use per OTS key) | 1685-1690 |
| Sign each tree root once (footnote 9) | 1710-1716 |
| Module support rules | 1691-1704, 1725-1732 |
| State discussion | 1762-1772 |
| Appendix A, LMS XDR | 2003-2191 |
| Appendix B, XMSS XDR and OIDs | 2216-2220, 2249-2266, 2390-2418 |
| XMSS^MT index bytes | 2427-2462 |

RFC 8554 (`rfc8554`):

| part | lines |
|---|---|
| Interface and exhaustion | 312-329 |
| u8str, u16str, u32str | 360-367 |
| coef | 437-443 |
| Out-of-range coef MUST raise an error | 476-478 |
| Typecodes are 4-byte big-endian | 480-488 |
| XDR | 517-642 |
| Standalone LM-OTS q MUST be 0 | 663-666 |
| Table 1 | 735-747 |
| Alg 0, LM-OTS private key | 762-793 |
| Alg 1, LM-OTS public key | 804-829 |
| Alg 2, checksum | 852-869 |
| Alg 3, LM-OTS sign | 884-914 |
| Alg 4a and 4b, LM-OTS verify | 933-1001 |
| Node numbering | 1028-1038 |
| Table 2 | 1071-1085 |
| Alg 5, LMS private key | 1098-1130 |
| T[r] and the LMS public key | 1141-1166 |
| LMS signature layout and path order | 1197-1264 |
| Increment q before release (MUST) | 1268-1283 |
| Alg 6 and 6a, LMS verify | 1321-1425 |
| HSS overview, L in 1..8 | 1427-1552 |
| Per-level parameter rule | 1554-1584 |
| Alg 7, HSS keygen | 1603-1621 |
| HSS signing and Alg 8 | 1636-1725 |
| HSS verify | 1743-1774 |
| Security string fields | 1924-2001 |
| IANA tables | 2034-2102 |
| Hash input formats | 2156-2207 |
| State management | 2219-2266 |
| Appendix A, pseudorandom key generation | 2471-2505 |
| Appendix B, p and ls formulas | 2541-2599 |
| Appendix F, test cases | 2700-3339 |

RFC 8391 (`rfc8391`):

| part | lines |
|---|---|
| The API MUST return the updated state | 349-353 |
| toByte | 459-463 |
| ADRS | 465-628 |
| base_w | 630-664 |
| WOTS+ parameters | 751-779 |
| chain, Alg 2 | 847-868 |
| WOTS+ private key | 870-890 |
| WOTS_genPK, Alg 4 | 920-930 |
| WOTS_sign, Alg 5 | 964-988 |
| WOTS_pkFromSig, Alg 6 | 1032-1056 |
| WOTS+ pseudorandom key | 1071-1092 |
| XMSS private key contents | 1197-1219 |
| RAND_HASH, Alg 7 | 1250-1263 |
| ltree, Alg 8 | 1295-1313 |
| treeHash, Alg 9 | 1315-1376 |
| XMSS_keyGen, Alg 10 | 1407-1452 |
| XMSS signature layout | 1463-1547 |
| Update the state before output (MUST NOT output first) | 1557-1559 |
| treeSig, Alg 11 | 1631-1645 |
| XMSS_sign, Alg 12 | 1653-1665 |
| Verify, Alg 13 and 14 | 1667-1762 |
| XMSS pseudorandom key | 1764-1786 |
| Index management | 1799-1809 |
| XMSS^MT | 1811-2228 |
| XMSS^MT keygen, Alg 15 | 1911-1945 |
| XMSS^MT signature | 1983-2054 |
| XMSS^MT sign, Alg 16 | 2079-2120 |
| XMSS^MT verify, Alg 17 | 2158-2204 |
| XMSS^MT pseudorandom key | 2206-2224 |
| Function instantiations | 2260-2336 |
| Tables 1-5 | 2359-2683 |
| Reference code | 2757-2766 |
| IANA WOTS+ | 2818-2831 |
| IANA XMSS | 2863-2892 |
| IANA XMSS^MT | 2919-2996 |

None of the three texts mentions floating point. They use lg and ceil only to define p, ls and len (rfc8554:2543-2546, rfc8391:765-766). Floating-point code that computes p, ls or len at run time is not a spec violation. Record it only if it gives a wrong value for a supported set.

## Version labels

LMS/HSS label:

| label | meaning |
|---|---|
| `sp800-208` | RFC 8554 formats plus at least one SP 800-208 set (n=24 or SHAKE) under the IANA typecodes below. |
| `rfc8554-only` | Only the SHA-256 n=32 sets (LM-OTS typecodes 1-4, LMS typecodes 5-9). SP 800-208 approves these sets (sp:877-878), so this label alone is not a mismatch. |
| `private-typecodes` | SP 800-208 sets under other values, for example values from the private-use range (rfc8554:2034-2038) or values chosen while SP 800-208 said TBD. |
| `draft` | Pre-RFC draft-mcgrew-hash-sigs encodings (other typecodes, separators or hash input layout). Use this label only when the code cites a draft. |
| `mixed` | The markers disagree. |
| `unclear` | The markers were not found. Say what you searched for. |

XMSS/XMSS^MT label:

| label | meaning |
|---|---|
| `sp800-208` | At least one SP 800-208 OID (XMSS 0x0D-0x15, XMSS^MT 0x21-0x38), or the PRFkeygen key derivation. |
| `rfc8391-only` | Only RFC 8391 sets. List any set SP 800-208 does not approve (XMSS 0x04-0x0C, XMSS^MT 0x09-0x20). |
| `variant` | XMSS-like code whose formats or derivations differ from RFC 8391 by design. Say what differs, for example the public-key layout, the padding in the keyed hashes, or the key derivation. |
| `draft` | Pre-RFC draft-irtf-cfrg-xmss encodings. Use this label only when the code cites a draft. |
| `mixed` | The markers disagree. |
| `unclear` | The markers were not found. Say what you searched for. |

## Parameter sets

LM-OTS (sig bytes = 4 + n(p+1), rfc8554:723). p and ls come from Appendix B (rfc8554:2543-2546). The n=32 SHA-256 rows match rfc8554:738-744 and rfc8554:2590-2596. The n=24 rows follow from the Appendix B formulas. Their p values match sp:924-930 and sp:996-1002.

| typecode | name | hash | n | w | p | ls | OTS sig bytes |
|---|---|---|---|---|---|---|---|
| 0x01-0x04 | LMOTS_SHA256_N32_W1/W2/W4/W8 | SHA-256 | 32 | 1/2/4/8 | 265/133/67/34 | 7/6/4/0 | 8516/4292/2180/1124 |
| 0x05-0x08 | LMOTS_SHA256_N24_W1/W2/W4/W8 | SHA-256/192 | 24 | 1/2/4/8 | 200/101/51/26 | 8/6/4/0 | 4828/2452/1252/652 |
| 0x09-0x0C | LMOTS_SHAKE_N32_W1/W2/W4/W8 | SHAKE256/256 | 32 | 1/2/4/8 | 265/133/67/34 | 7/6/4/0 | 8516/4292/2180/1124 |
| 0x0D-0x10 | LMOTS_SHAKE_N24_W1/W2/W4/W8 | SHAKE256/192 | 24 | 1/2/4/8 | 200/101/51/26 | 8/6/4/0 | 4828/2452/1252/652 |

LMS has h = 5, 10, 15, 20, 25 in that order inside each range. pub bytes = 24 + m. sig bytes = 12 + n(p+1) + m×h (rfc8554:1388-1390).

| typecodes | name | hash | m | pub bytes | auth path bytes for h=5..25 |
|---|---|---|---|---|---|
| 0x05-0x09 | LMS_SHA256_M32_H* | SHA-256 | 32 | 56 | 160..800 |
| 0x0A-0x0E | LMS_SHA256_M24_H* | SHA-256/192 | 24 | 48 | 120..600 |
| 0x0F-0x13 | LMS_SHAKE_M32_H* | SHAKE256/256 | 32 | 56 | 160..800 |
| 0x14-0x18 | LMS_SHAKE_M24_H* | SHAKE256/192 | 24 | 48 | 120..600 |

Typecode sources. 0x01-0x04 and 0x05-0x09 come from rfc8554:517-523, 569-577 and 2043-2099. SP 800-208 prints TBD for all other values (sp:922-1025, 2010-2013). The values 0x05-0x10 (LM-OTS) and 0x0A-0x18 (LMS) are the IANA assignments. They are not in `$PQ_VERIFY_REFS/`, so cross-check them against the IANA LMS registries. The ACVP LMS vectors confirm four of them. LMOTS_SHA256_N24_W1 = 5, N24_W2 = 6, LMS_SHA256_M24_H5 = 0x0A and M24_H10 = 0x0B. The LM-OTS and LMS registries are separate, so value 5 means N24_W1 as an OTS type and M32_H5 as an LMS type (rfc8554:2107-2110).

HSS has a public key of 4 + LMS pub bytes, with L in 1..8 (rfc8554:1506). The signature is 4 bytes plus the LMS signatures of all levels plus Nspk LMS public keys (rfc8554:1717-1725).

XMSS has w = 16 for every set. len = 67 for n=32 and 51 for n=24. pk = 4 + 2n. sig = 4 + n + (len + h)×n (rfc8391:1465). The n=32 sizes match rfc8391:2480-2484.

| OIDs (h=10/16/20) | name | hash family | n | sig bytes | approved |
|---|---|---|---|---|---|
| 0x01/0x02/0x03 | XMSS-SHA2_*_256 | SHA-256, 32-byte pad | 32 | 2500/2692/2820 | yes (sp:1077-1081) |
| 0x0D/0x0E/0x0F | XMSS-SHA2_*_192 | T192(SHA-256), 4-byte pad | 24 | 1492/1636/1732 | yes (sp:1131-1135) |
| 0x10/0x11/0x12 | XMSS-SHAKE256_*_256 | SHAKE256 out 256, 32-byte pad | 32 | 2500/2692/2820 | yes (sp:1186-1190) |
| 0x13/0x14/0x15 | XMSS-SHAKE256_*_192 | SHAKE256 out 192, 4-byte pad | 24 | 1492/1636/1732 | yes (sp:1241-1245) |
| 0x04-0x06 | XMSS-SHA2_*_512 | SHA-512 | 64 | | no (sp:1084-1085, rfc8391:2876-2880) |
| 0x07-0x09 | XMSS-SHAKE_*_256 | SHAKE128 | 32 | | no (rfc8391:2882-2886) |
| 0x0A-0x0C | XMSS-SHAKE_*_512 | SHAKE256 out 512 | 64 | | no (rfc8391:2888-2892) |

XMSS^MT has sig = ceil(h/8) + n + (h + d×len)×n (rfc8391:1985-1986). The index takes 3, 5 or 8 bytes for h = 20, 40 or 60 (sp:2427-2462). The (h,d) order inside each range is 20/2, 20/4, 40/2, 40/4, 40/8, 60/3, 60/6, 60/12.

| OIDs | family | n | sig bytes in (h,d) order | approved |
|---|---|---|---|---|
| 0x01-0x08 | SHA2_256 | 32 | 4963, 9251, 5605, 9893, 18469, 8392, 14824, 27688 (rfc8391:2648-2662) | yes (sp:1096-1114) |
| 0x21-0x28 | SHA2_192 | 24 | 2955, 5403, 3437, 5885, 10781, 5144, 8816, 16160 | yes (sp:1148-1166) |
| 0x29-0x30 | SHAKE256_256 | 32 | as SHA2_256 | yes (sp:1203-1221) |
| 0x31-0x38 | SHAKE256_192 | 24 | as SHA2_192 | yes (sp:1258-1276) |
| 0x09-0x10, 0x11-0x18, 0x19-0x20 | SHA2_512, SHAKE(128)_256, SHAKE_512 | 64/32/64 | | no (rfc8391:2942-2996) |

The XMSS and XMSS^MT registries reuse the same numbers. 0x01 is XMSS-SHA2_10_256 and also XMSSMT-SHA2_20/2_256 (rfc8391:2870, 2926). The WOTS+ OIDs are 0x01 (SHA2_256), 0x05, 0x06 and 0x07 (sp:1052-1059, 2216-2220).

## LMS and LM-OTS markers

| id | what to find | spec value | divergence to look for |
|---|---|---|---|
| L1 | typecode table | as in Parameter sets, 4-byte big-endian (rfc8554:480-488) | TBD-era or private values (label `private-typecodes`); OTS and LMS tables merged |
| L2 | hash per family | SHA-256. SHA-256/192 is the leftmost 24 bytes of SHA-256 (sp:518-519, 527-528). SHAKE256 with 32 or 24 output bytes (sp:521-525) | SHA-224 or SHA-512/192 for /192; SHAKE128; the rightmost bytes |
| L3 | coef | `(2^w-1) AND (byte(S, floor(i*w/8)) >> (8 - (w*(i%(8/w)) + w)))`, MSB first (rfc8554:441-443) | LSB-first digits |
| L4 | checksum | 16-bit sum of (2^w-1-coef(Q,i,w)) for i < 8n/w, then `<< ls` (rfc8554:852-858). It is appended as 2 bytes, and the digits come from Q ‖ Cksm(Q) for i < p (rfc8554:906) | ls missing, or ls taken from the n=32 table for n=24 (ls is 8 for N24_W1 and 7 for N32_W1) |
| L5 | chain hash | `H(I ‖ u32str(q) ‖ u16str(i) ‖ u8str(j) ‖ tmp)`. Keygen uses j = 0..2^w-2 (rfc8554:815-819). Verify uses j = a..2^w-2 (rfc8554:993-994) | j off by one; i written as 1 byte |
| L6 | OTS public key | `K = H(I ‖ u32str(q) ‖ u16str(D_PBLC=0x8080) ‖ y[0] ‖ ... ‖ y[p-1])` (rfc8554:822, 826-827) | |
| L7 | message hash | `Q = H(I ‖ u32str(q) ‖ u16str(D_MESG=0x8181) ‖ C ‖ message)`, where C is n random bytes (rfc8554:893, 904) | C after the message; a 32-byte C for n=24 |
| L8 | tree hashes | Leaf r = 2^h + q is `H(I ‖ u32str(r) ‖ u16str(D_LEAF=0x8282) ‖ K)`. Interior nodes are `H(I ‖ u32str(r) ‖ u16str(D_INTR=0x8383) ‖ T[2r] ‖ T[2r+1])` (rfc8554:1141-1150). Verify puts path[i] on the left when node_num is odd (rfc8554:1411-1423) | leaf numbered q, not 2^h + q; path stored top-down |
| L9 | encodings | The OTS sig is `u32str(otstype) ‖ C ‖ y[0..p-1]` (rfc8554:914). The LMS sig is `u32str(q) ‖ ots_sig ‖ u32str(lmstype) ‖ path[0..h-1]`, where path[0] is the other child of the leaf's parent (rfc8554:1199-1212). The LMS pub is `u32str(lmstype) ‖ u32str(otstype) ‖ I ‖ T[1]` (rfc8554:1159) | |
| L10 | private key derivation | `x_q[i] = H(I ‖ u32str(q) ‖ u16str(i) ‖ u8str(0xff) ‖ SEED)`, with SEED of m bytes (rfc8554:2476, 2492). RFC 8554 makes this a MAY (rfc8554:780-793, 1111-1118). SP 800-208 makes it a shall, with one SEED per LMS instance from an approved RBG (sp:1313-1317), and a separate I and SEED for each LMS instance in HSS (sp:1319-1320). The ACVP keyGen expected keys follow this formula with a 24-byte SEED | another PRF or DRBG for x_q[i]; child I and SEED derived from the parent's seed |
| L11 | set rules | LMS and LM-OTS use the same hash, and h is in {5,...,25} (sp:849-851). RFC 8554 only says SHOULD (rfc8554:1053-1057) | keygen allows mixed hash families |

## HSS markers

| id | what to find | spec value | divergence to look for |
|---|---|---|---|
| H1 | public key | `u32str(L) ‖ pub[0]` (rfc8554:1616, 629-632), with L in 1..8 (rfc8554:1504-1508) | L omitted (a plain LMS key offered as "HSS") |
| H2 | signature | `u32str(Nspk) ‖ sig[0] ‖ pub[1] ‖ ... ‖ sig[Nspk-1] ‖ pub[Nspk] ‖ sig[Nspk]`, with Nspk = L-1 (rfc8554:1655-1660, 1709-1725) and at most 7 signed keys (rfc8554:640) | |
| H3 | signed object | Level i signs the full LMS public key bytes of level i+1 (24 + m bytes). Verify passes `publist[i]` as the message (rfc8554:1760-1765) | signs only T[1], or I ‖ T[1] |
| H4 | levels | The same hash family at every level, and the same LMS and LM-OTS sets within a level (sp:857-862). The RFC allows different sets per level (rfc8554:1554-1565), but the signer MUST NOT change a level's set (rfc8554:1575-1584) | |
| H5 | key generation | Each level is an independent LMS key with a fresh I (rfc8554:1545-1546, 1620-1621, 1647-1650; sp:1319-1320). Through the API, the k-th replacement bottom tree starts at signature k·2^h + 1, so seeing two replacements needs 2·2^h + 1 signatures | |

## XMSS and XMSS^MT markers

| id | what to find | spec value | divergence to look for |
|---|---|---|---|
| X1 | OID tables | as in Parameter sets, with the XMSS and XMSS^MT registries kept apart | SHAKE256_256 sets mapped to the RFC SHAKE128 OIDs 0x07-0x09 |
| X2 | keyed hashes | `F, H, H_msg, PRF, PRFkeygen = Hash(toByte(t, pad) ‖ KEY ‖ M)` with t = 0, 1, 2, 3, 4. SHA2_256 uses a 32-byte pad (rfc8391:2272-2281, sp:1116-1120). SHA2_192 is T192(SHA-256(toByte(t, **4**) ‖ ...)) (sp:1171-1175). SHAKE256_256 is SHAKE256(toByte(t, 32) ‖ ..., 256) (sp:1226-1230). SHAKE256_192 is SHAKE256(toByte(t, **4**) ‖ ..., 192) (sp:1281-1285) | an n-byte (24-byte) pad for the n=24 sets; SHAKE128 for SHAKE256_256 |
| X3 | ADRS | 8 big-endian 32-bit words. They are layer, tree (2 words), type, then words that depend on the type. Type 0 has OTS addr, chain, hash, keyAndMask (rfc8391:530-546). Type 1 has L-tree addr, tree height, tree index, keyAndMask (rfc8391:567-583). Type 2 has padding 0, tree height, tree index, keyAndMask (rfc8391:596-612). setType zeroes the 4 following words (rfc8391:517-519, 623-628) | little-endian words; stale words after setType; the SLH-DSA 22-byte compressed ADRS |
| X4 | key and bitmask | chain uses KEY = PRF(SEED, ADRS km=0) and BM = PRF(SEED, ADRS km=1), then F(KEY, tmp XOR BM), with hash address i+s-1 (rfc8391:861-867). RAND_HASH uses KEY km=0, BM_0 km=1, BM_1 km=2, then H(KEY, (L XOR BM_0) ‖ (R XOR BM_1)) (rfc8391:1256-1263). PRF here is Hash(toByte(3,pad) ‖ SEED ‖ ADRS) | bitmask applied after F; BM_0 and BM_1 swapped |
| X5 | WOTS+ digits | w = 16, len_1 = 2n, len_2 = 3 (rfc8391:761-766). base_w is MSB first (rfc8391:640-661). csum = sum(w-1-msg[i]), shifted left by 8 - ((len_2 × lg w) % 8) = 4, written as toByte(csum, 2), then split into 3 base-16 digits (rfc8391:976-983) | shift missing; checksum digits read from the low end |
| X6 | ltree | Alg 8 (rfc8391:1295-1313) pairs nodes and carries an odd last node up unchanged. Tree height grows by 1 per round. It uses a type 1 ADRS with L-tree address = leaf index (rfc8391:1363-1364) | odd node hashed with zero |
| X7 | tree and auth path | treeHash uses a type 2 ADRS, with tree index (index-1)/2 on each merge (rfc8391:1366-1373). auth[j] = Node(j, floor(i/2^j) XOR 1) (rfc8391:1484-1488). See rootFromSig (rfc8391:1714-1726) | |
| X8 | message hash | r = PRF(SK_PRF, toByte(idx_sig, 32)) (rfc8391:1662). M′ = H_msg(r ‖ root ‖ toByte(idx_sig, n), M), with a 3n-byte KEY (rfc8391:1191-1192, 1663) | idx written as 4 bytes in the key; SEED in place of root |
| X9 | encodings | The XMSS pk is `OID ‖ root ‖ SEED` (rfc8391:1428, 1438-1452). The XMSS sig is `idx_sig (4) ‖ r ‖ sig_ots ‖ auth` (rfc8391:1465-1475). The XMSS^MT pk is `OID ‖ root ‖ SEED` (rfc8391:1944). The XMSS^MT sig is `idx_sig (ceil(h/8)) ‖ r ‖ layer 0 ... layer d-1 reduced sigs`, each (h/d + len)×n bytes (rfc8391:1985-1997, 2027-2054). The private key format is free (rfc8391:1874-1875) | OID in the signature; pk without OID |
| X10 | XMSS^MT split | idx_tree is the top h - h/d bits and idx_leaf the low h/d bits (rfc8391:2100-2102). The next layer's leaf is the low h/d bits of idx_tree, and idx_tree shifts down by h/d (rfc8391:2111-2112). The ADRS gets layer j and tree idx_tree (rfc8391:2115-2116). Upper layers sign the n-byte root directly, without H_msg (rfc8391:1833-1836, 2117; sp:1572-1580). H_msg uses toByte(idx_sig, n) even though the signature holds ceil(h/8) bytes (rfc8391:2096, 2169-2170) | the index in H_msg written with ceil(h/8) bytes |
| X11 | key generation | SP 800-208 requires sk[j] = PRFkeygen(S_XMSS, SEED ‖ ADRS), with ADRS = type 0, layer L, tree t, OTS addr i, chain j, hash 0, keyAndMask 0 (sp:1332-1339, 1502-1515). It also requires a separate random S_XMSS for each XMSS key, including each tree of an XMSS^MT key (sp:1337-1339), and SK_PRF and SEED from an approved RBG (sp:1328-1330). RFC 8391 leaves the method free. Its example is sk[i] = PRF(S_ots, toByte(i, 32)) with S_ots[i] = PRF(S, toByte(i, 32)) (rfc8391:1083-1092, 1783-1784), and S[x][y] for XMSS^MT (rfc8391:2222-2224) | the RFC example; PRF(sk_seed, ADRS) followed by a seed expansion step |
| X12 | set rules | d divides h. Every layer has the same tree height and w (rfc8391:1828-1831). Only w = 16 sets exist (rfc8391:2365-2366) | |

X11 is visible only through key generation from given seeds. Verification and signature validity do not depend on it (rfc8391:1076-1077). Code that follows the RFC example produces keys that SP 800-208 §6.2 does not allow, but its signatures still verify. Record this as "keygen differs from SP 800-208 §6.2". It is a mismatch only for an API that takes S_XMSS and SEED as inputs, with the oracle's public key as the counterexample.

## Input checks and API behaviour

Classify each missed check. It is a `mismatch` when you can build an input that the spec's algorithm rejects and the implementation accepts. That input is the counterexample. It is a `missing-check` row when the spec's algorithm has no explicit reject step for that input, or when the implementation fails closed (rejects, returns an error or crashes) where the spec rejects. A crash or an out-of-bounds read also gets a memory-safety note.

LMS/HSS verifier. RFC 8554 Alg 4b, Alg 6, Alg 6a and §6.3 are explicit, so a missed check is usually a mismatch.

- V1 the public key length is exactly 24 + m (rfc8554:1334-1335), and at least 8 bytes are present before the typecodes are read (rfc8554:1323). Unknown typecodes are errors (XDR `default: void`, rfc8554:556-557, 592-593, 623-624).
- V2 the LM-OTS typecode in the signature equals the one in the public key (rfc8554:1370-1371). A verifier that parses with the key's typecode and never reads the signature's gives a counterexample.
- V3 the LMS typecode in the signature equals the one in the public key (rfc8554:1383-1384). The ACVP "modify signature header" cases test exactly this.
- V4 q < 2^h (rfc8554:1388). Without this check, the root loop runs more than h times and reads past path[h-1] (rfc8554:1412-1422).
- V5 the LMS signature length is exactly 12 + n(p+1) + m×h (rfc8554:1388-1390), and at least 12 + n(p+1) bytes are present before the LMS typecode is read (rfc8554:1373-1375). Test with one byte appended and with one byte cut off.
- V6 HSS Nspk + 1 = L (rfc8554:1750-1752). In C, a 32-bit Nspk + 1 wraps. Test a public key with L = 0 and a signature with Nspk = 0xFFFFFFFF. Also test L = 9, which is outside 1..8 (rfc8554:1506).
- V7 HSS extra bytes after the last LMS signature. The pseudocode parses each signature and passes on the rest (rfc8554:1757, 1769-1774), but does not say what to do with leftover bytes. The XDR fixes the structure (rfc8554:639-642). A verifier that accepts extra bytes there is a `missing-check` row, not a mismatch.
- V8 levels with different hash families. SP 800-208 restricts key generation (sp:857-862), not verification. Record what the verifier does as a note.
- V9 standalone LM-OTS API, only if exposed. q must be 0 (rfc8554:663-666). coef past the end MUST raise an error (rfc8554:476-478).

XMSS/XMSS^MT verifier. Alg 14 and Alg 17 have no explicit length or index check, so these are `missing-check` rows unless a counterexample exists.

- V10 the signature length is exactly 4 + n + (len + h)×n, or ceil(h/8) + n + (h + d×len)×n for XMSS^MT (rfc8391:1465, 1985-1986). Test inputs with one byte appended and with one byte cut off.
- V11 idx_sig < 2^h. Alg 14 and Alg 17 do not check it (rfc8391:1747-1762, 2158-2204). An out-of-range index changes every address, so acceptance would need a forgery (inferred). Check for out-of-bounds use of the index.
- V12 the public key length is 4 + 2n. The OID selects n, h and d, and an unsupported OID is rejected. The API must know which registry (XMSS or XMSS^MT) the OID belongs to (rfc8391:2870, 2926).
- V13 any other failure MUST return fail (rfc8391:1676-1677). This includes errors from internal hash calls.

Signer and state. These are API notes, unless a spec "shall" breaks in an observable output. Then the pair of outputs is the counterexample.

- S1 the index is incremented and stored before the signature is released (rfc8554:1268-1277; rfc8391:1557-1559; sp:1685-1690). To test through the API, sign twice and check that the two signatures carry q and q+1. Two different messages signed at the same q through the public API break sp:1689-1690 observably.
- S2 exhaustion. After 2^h signatures an LMS key signals that no next key exists (rfc8554:325-329). An exhausted HSS root MUST NOT sign (rfc8554:1641-1644, 1674-1675). The XMSS^MT index stays at most 2^h - 1 (rfc8391:1856-1859). To test through the API, sign at the last index, check that this signature verifies with q = 2^h - 1, then check that the next sign fails.
- S3 each HSS or XMSS^MT tree root is signed once and the signature stored (sp:1710-1716, footnote 9). RFC 8391 Alg 16 signs the roots again on every call (rfc8391:2109-2119). The output is the same, so this is an API and fault-resistance note only.
- S4 randomness. LMS I, SEED and C come from an approved RBG (sp:1304-1324). XMSS SK_PRF, SEED and S_XMSS also come from an approved RBG (sp:1328-1339). XMSS r is deterministic by design (rfc8391:1662). A fixed or caller-supplied C is an RNG note, not a mismatch.
- S5 state API. RFC 8391 requires the API to return the updated state (rfc8391:349-353). Copies or partial keys must keep each index single-use (rfc8391:1799-1809). Note any API that copies a private key together with its counter.

## Header lines for this checklist

Put these lines under the block header of `TEMPLATE.md`. Use one table for the markers and a second table for the checks.

```
LMS/HSS present: <yes, own code | yes, copied from <origin> (evidence) | wrapper of <library> | no (what the matching files are)>
XMSS present: <same choices; "no (SLH-DSA internals only)" for SLH-DSA xmss files>
LMS version: <label>   LM-OTS sets: <typecodes>   LMS sets: <typecodes>   HSS: <yes, L range | no>   Interfaces: <keygen from SEED and I / random keygen / sign / verify / standalone LM-OTS>
XMSS version: <label>   OIDs: <list, mark non-approved>   XMSS^MT: <yes (OIDs) | no>   Keygen: <PRFkeygen | RFC example | other (say what)>   Interfaces: <...>
State: <S1-S5, one line each with file:line>
Native test: <function to call; which ACVP groups and Appendix F cases its API can express; what it cannot express and why>
```

Every "value found" cites a file:line you read. Name the implementation's own KAT or ACVP test files and say which version and parameter sets they look like.

## ACVP and RFC test data

`python3 -I fetch/sources.py ACVP-Server` fetches usnistgov/ACVP-Server into `$PQ_VERIFY_SOURCES/ACVP-Server/` (set `PQ_VERIFY_SOURCES` to use another directory). `acvp/acvp_lms.py` reads the LMS files there and prints one JSON line per test. Each line merges the group fields, the prompt, the expected result and the `reason` from internalProjection. The usage line at the top of the script gives the arguments. They select keyGen, sigGen or sigVer, the revision (1.0 or SP800-208), and filters on group fields such as `lmsMode=LMS_SHA256_M24_H5`.

The LMS files held these groups when this checklist was written. Recount them after you fetch.

| file | groups (tgId: lmsMode / lmOtsMode: tests) | total | message length |
|---|---|---|---|
| LMS-keyGen-1.0 | 1: M24_H5 / N24_W2: 5; 2: M24_H10 / N24_W1: 4 | 9 | |
| LMS-sigGen-1.0 | 1: M24_H5 / N24_W1: 10; 2: M24_H10 / N24_W2: 10 | 20 | 128 bytes |
| LMS-sigGen-SP800-208 | 1: M24_H10 / N24_W2: 10; 2: M24_H5 / N24_W1: 32 | 42 | 128-4096 bits |
| LMS-sigVer-1.0 | 1: M24_H5 / N24_W1: 4; 2: M24_H10 / N24_W2: 4 | 8 | 128 bytes |
| LMS-sigVer-SP800-208 | 1: M24_H5 / N24_W1: 4; 2: M24_H10 / N24_W2: 4 | 8 | 8-65536 bits |

What ACVP covers:

- Only SHA-256/192 with LMS_SHA256_M24_H5 and H10 (0x0A, 0x0B) and LMOTS_SHA256_N24_W1 and W2 (5, 6). The other 18 LMS and 14 LM-OTS typecodes are not covered. This includes all of the n=32 SHA-256 sets in RFC 8554.
- Plain LMS keys and signatures, not HSS. The public keys are 48 bytes, start with the LMS typecode and have no L word. To feed an HSS-only API, wrap a key as `u32str(1) ‖ pub` and a signature as `u32str(0) ‖ sig`.
- keyGen gives `seed` (24 bytes) and `i`. The expected publicKey equals the RFC 8554 Appendix A derivation (L10). Only an API that accepts SEED and I can run keyGen. Before you trust an oracle, check that it reproduces every keyGen case.
- sigGen gives no private key. Every expected signature should verify under the group publicKey, so check that with your oracle first. The q values are out of order, and SP800-208 group 2 (H5) uses each of the 32 leaves exactly once. For an implementation under test, ACVP sigGen means that the implementation signs and the oracle verifies under the implementation's public key.
- sigVer has 4 cases per group. Their reasons are `no modification` (True), `modify message`, `modify signature` and `modify signature header` (False). The header cases change the LMS typecode inside the signature (V3).
- ACVP does not test V1, V2, V4, V5, V6, V7, HSS, SHAKE, n=32, W4, W8 or H15-H25.
- The SP800-208 revision differs from 1.0 only by variable message lengths (`messageLength` in bits, all byte-aligned), per its `registration.json`.

XMSS. ACVP-Server has no XMSS or XMSS^MT files. RFC 8391 has no test vectors and points to its reference code (rfc8391:2757-2766). No published vector covers the SP 800-208 XMSS sets. A native XMSS test needs an oracle, such as `oracles/xmss/cli.py`, plus cross-checks between independent implementations.

RFC 8554 Appendix F has SHA-256 n=32 cases only, both HSS with L=2.

- Test Case 1 (rfc8554:2709-2974). The public key is at 2709-2722, with L = 2 and a top level of LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W8 (2715-2716). The message is at 2723-2737 (162 bytes). The signature is at 2751-2974 (2644 bytes). It has Nspk = 1, top q = 5 (2759), a signed level-1 key H5/W8 (2863-2868) and bottom q = 10 (2873).
- Test Case 2 (rfc8554:2975-3339). The private key data come from the Appendix A procedure (2978-2986). The top SEED is at 2980-2981 and I at 2982. The second-level SEED is at 2984-2985 and I at 2986. The public key is at 2990-3003, with L = 2 and a top level of LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4 (2996-2997). The message is at 3004-3016 (131 bytes). The signature is at 3031-3339 (3860 bytes). It has top q = 3 (3039), a second-level key H5/W8 (3226-3231) and bottom q = 4 (3236).
- Validate an oracle on these cases before you use it, for example `oracles/lms/cli.py`. Both signatures must verify. A flipped last byte and one appended byte must be rejected. The second-level public key (3227-3231) must regenerate from SEED and I at 2984-2986 through Appendix A.

## Confirming a suspect

- Reference oracles. `oracles/lms/cli.py` covers RFC 8554 with the SP 800-208 sets. `oracles/xmss/cli.py` covers RFC 8391 with the SP 800-208 sets. Each oracle's README lists which parameter sets passed which validation check; rely on an oracle only for those. Use them for expected keys and signatures, and for the expected verify result of crafted inputs such as those in V1 to V13.
- Differential tests. Start from `difftest/` to feed the same inputs to your implementation and to an oracle, and compare the outputs.
