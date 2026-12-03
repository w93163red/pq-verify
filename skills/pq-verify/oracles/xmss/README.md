# XMSS / XMSS^MT reference oracle

`xmss.py` implements XMSS and XMSS^MT from RFC 8391 with the SP 800-208 parameter sets and key
generation (SP 800-208 Sections 5, 6.2 and 7.2.1). It uses only `hashlib`. ACVP has no XMSS
vectors and RFC 8391 has no test vectors, so the oracle is validated against the spec tables
and against the RFC 8391 reference implementation XMSS/xmss-reference, which supports every set
the oracle has.

## Run the validation

```
fetch/refs.sh
oracles/xmss/run.sh                         # Python only, under a minute
python3 -I fetch/sources.py xmss-reference
XCHECK=1 oracles/xmss/run.sh                # adds the cross-check (gcc, libcrypto; ~10 min with JOBS=8)
XCHECK=1 BIG=1 oracles/xmss/run.sh          # adds XMSS-SHA2_16_256 (15 to 35 more minutes)
```

The last line is `RESULT: all XMSS oracle checks passed`. `run.sh` also runs a negative control:
a copy of `xmss.py` with the SP 800-208 OIDs shifted by one must fail the table check.

## Interface

`cli.py` takes hex in and prints hex out. Run `python3 -I oracles/xmss/cli.py --help` for the
full usage.

```
python3 -I cli.py keygen XMSS-SHA2_10_256 --s <n B> --sk-prf <n B> --seed <n B> [--method sp800-208|rfc8391]
python3 -I cli.py sign   XMSSMT-SHAKE256_20/4_192 --s ... --sk-prf ... --seed ... --idx 77 --msg <hex>
python3 -I cli.py verify XMSS-SHA2_10_256 --pk <hex> --msg <hex> --sig <hex>
python3 -I cli.py list
```

The CLI covers 77 parameter sets: the 44 of RFC 8391 (12 XMSS, 32 XMSS^MT) and the 44 of
SP 800-208 Tables 10-17. The 11 SHA2_*_256 sets are in both. `list` marks the 44 SP 800-208 sets
`approved=yes`. The 33 RFC-only sets (SHA2-512, SHAKE128, SHAKE256 with n = 64) are labelled
`approved=no`.

There are two key derivations.

- `--method sp800-208` is the default and the one SP 800-208 Section 8.1 makes mandatory:
  `sk[j] = PRFkeygen(S_XMSS, SEED || ADRS)` with ADRS = (layer, tree, type 0, OTS index i,
  chain j, hash 0, keyAndMask 0), from Section 6.2 and Algorithm 10'. PRFkeygen is
  `toByte(4, pad) || KEY || M` with pad = 32 for n = 32 and pad = 4 for n = 24. For the RFC-only
  sets the same pattern with that set's padding is an extension, because no text defines
  PRFkeygen there.
- `--method rfc8391` is RFC 8391's suggested method (Sections 3.1.7, 4.1.11 and 4.2.6):
  `S_ots[i] = PRF(S, toByte(i, 32))` and `sk[j] = PRF(S_ots[i], toByte(j, 32))`, with
  `S[x][y] = PRF(PRF(S_MT, toByte(y, 32)), toByte(x, 32))` for tree x of layer y. RFC 8391's
  Algorithms 10 and 15 themselves draw every `wots_sk` at random. The RFC says the choice "does
  not affect interoperability", so only signatures, not keys, can be compared across methods.

`--s` is one S_XMSS used for every tree of an XMSS^MT. In the Python API,
`Key(..., seed_for=lambda layer, tree: ...)` gives each tree its own S_XMSS, as SP 800-208
Section 6.2 requires for a distributed key.

Verification returns `VALID` or `INVALID: <reason>`. The parameters come from the public key's
OID within the family of the given name. It checks the public-key length 4 + 2n, the exact
signature length, idx_sig < 2^h, and then the root (Algorithms 14/17 with 13). The length and
OID checks follow the XDR formats, which fix every size per OID. The explicit `idx_sig < 2^h`
check is not in the RFC pseudocode. Algorithm 13 run on such an index puts tree address
idx >> h at the top layer, so it fails anyway except with negligible probability.

## What the validation covers

1. Spec tables and self-consistency (`validate.py`, 312 checks). Every row of RFC 8391 Sections
   5.3, 5.4 and 8 (name, hash, n, len, h, d, OID) and of SP 800-208 Tables 10-17 is parsed from
   the text and equals the oracle's table. The 11 sets in both texts agree, and the oracle has
   no set the texts lack. Signature sizes equal RFC 8391 Section 5.3.1 for the six XMSS-SHA2
   rows. For one XMSS^MT 20/4 set per hash family and both key derivations, the oracle's
   signature verifies and 9 mutations are rejected at the expected check.
2. Cross-check with xmss-reference (`xcheck/xcheck_xmssref.py`, `xcheck/xmssref_cli.c`), on every
   parameter set whose per-layer tree height h/d is at most 10 (49 of the 77 sets). The same
   (S_XMSS, SK_PRF, SEED) goes to both sides. Public keys must be equal. Signatures at indices
   0, 1, 2^(h/d) - 1, 2^(h/d) (XMSS^MT only) and one random index must be equal byte for byte,
   and each verifier must accept the other's signature. At the last index 2^h - 1 the check is
   that the reference verifier accepts the oracle's signature. Both verifiers must reject 8
   mutations of every signature. A signature made with the RFC 8391 key derivation must verify
   under the reference.

### Not cross-checked

The 28 sets with per-layer height 16 or 20, except XMSS-SHA2_16_256 under `BIG=1`. Python needs
about 6 minutes for an h = 16 tree and over an hour for h = 20. For these sets the code path
differs from a checked set only in the loop bound h/d. The OID, n, hash, padding and idx width
are all exercised by checked sets of the same family and total height.

## Where the texts leave gaps or disagree

- Key derivation. RFC 8391 leaves it open and suggests PRF(S, toByte(i, 32)) chains. SP 800-208
  mandates `PRFkeygen(S_XMSS, SEED || ADRS)`. The two give different public keys from the same
  seeds.
- RFC 8391 Section 4.2.6 writes `S[x][y] = PRF(PRF(S, toByte(y, 32)), toByte(x, 32))` with `S`
  where the surrounding text calls the input `S_MT`. The oracle reads it as S_MT.
- SP 800-208 Section 6.2 requires a separate S_XMSS for every XMSS key pair, "including XMSS
  keys that belong to a single XMSSMT instance". Algorithm 10' also draws a separate SK_PRF per
  tree, where RFC 8391 Algorithm 15 has one SK_PRF. No output can show which was used, so no
  test can catch it.
- SP 800-208's n = 24 functions pad the function index to 4 bytes (`toByte(x, 4)`), not to n
  bytes as RFC 8391's n = 32 and n = 64 sets do. An implementation that pads to 24 bytes gets
  different keys and signatures.
- SP 800-208 Algorithm 12' signs an upper layer with r = 0 and M' = M. That equals RFC 8391
  Algorithm 16's treeSig on the root, so the two specs produce the same XMSS^MT signatures.
- RFC 8391 never says what verification does with idx_sig >= 2^h (see Interface above).
