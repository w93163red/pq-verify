# SLH-DSA reference oracle

`fips205.py` is Markku-Juhani O. Saarinen's Python implementation of FIPS 205 from
[mjosaarinen/py-acvp-pqc](https://github.com/mjosaarinen/py-acvp-pqc), copied unchanged (public
domain, see `NOTICE`). It imports pycryptodome's `Crypto.Hash` names. The `Crypto/` package here
is a small adapter over `hashlib`, so the oracle needs only the Python standard library.
`test_slhdsa.py` is a stub for the unit-test import that `fips205.py` makes.

## Run the validation

```
python3 -I fetch/sources.py ACVP-Server
oracles/slhdsa/run.sh                    # every ACVP case, about 2 minutes on 8 workers
oracles/slhdsa/run.sh --s-sigmax 3       # faster: 3 sigGen cases per group on the slow 's' sets
```

It runs all 1248 NIST ACVP SLH-DSA cases (keyGen, sigGen and sigVer; internal and external
interfaces; pure and pre-hash; deterministic and randomized) and writes a per-group table to
`$PQ_VERIFY_WORK/oracle-slhdsa/acvp.tsv`. Then it runs a negative control: a copy of `fips205.py` with one ADRS type
constant changed must fail every keyGen case. The last line is
`RESULT: all SLH-DSA oracle checks passed`.

## Interface

`oracle.py` takes hex in and prints hex out.

```
python3 -I oracle.py keygen PARAM --sk-seed H --sk-prf H --pk-seed H        # prints pk, sk
python3 -I oracle.py sign   PARAM --sk H --msg H [--ctx H] [--ph HASHALG | --internal] [--addrnd H]
python3 -I oracle.py verify PARAM --pk H --msg H --sig H [--ctx H] [--ph HASHALG | --internal]
python3 -I oracle.py list
```

No `--addrnd` means deterministic signing (addrnd = PK.seed). `--internal` signs or verifies
the raw message M' (Algorithms 19 and 20, no domain-separation prefix). A context longer than
255 bytes prints `error: ctx too long` and exits 2. `verify` exits 0 for true and 1 for false.
