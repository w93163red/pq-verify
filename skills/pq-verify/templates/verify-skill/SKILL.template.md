---
name: verify-<scheme>-conformance
description: "Use when a change touches <the covered files>, or before a release, to recheck that <repository>'s <scheme> still matches <standard> on every NIST ACVP vector and the pq-verify oracle cases. Runs one command and explains how to read a failure."
---

# Recheck <scheme> conformance

**Property.** For every case below, <repository>'s public <scheme> API returns exactly what
<standard> specifies.

**Rerun.** `.pq-verify/rerun.sh` (add a commit to test one that is not HEAD). It needs the
pq-verify skill, found in a common skill or plugin directory or through
`PQ_VERIFY_HOME=<pq-verify skill directory>`. Vectors are cached in
`~/.cache/pq-verify` (`PQ_VERIFY_CACHE` moves it; reuse the same cache so nothing is fetched
twice). It ends with `RESULT: all cases passed and every negative control failed
as it must` (known findings print KNOWN and a note), or with FAIL lines.

## Coverage record

- Sync commit: `<full sha>`. Move it forward only after you confirm that the harness still
  calls the same API and the run passes (or fails only on the known findings) at the new
  commit.
- Covered files and functions: <path:function list>.
- Harness: `.pq-verify/harness/<file>`, calling <entry points>.
- Ops and parameter sets: <table from the report, with pass counts>.
- Not covered: <UNSUPPORTED list and why>.
- Known findings at the sync commit: <F-numbers from .pq-verify/REPORT.md, or none>.

## Does my change need a rerun?

Run `git diff <sync commit> -- <covered paths>`. Any change there, or to the public API
signatures the harness calls, needs a rerun. A change to the API itself also needs a harness
update: keep the harness calling the public API the way users do.

## Reading a failure

- `HARNESS ERROR` or a count mismatch: the harness crashed or printed the wrong number of lines.
  Fix the harness.
- FAIL on every case of one op: almost always the harness (argument order, hex decoding, an
  API change). Check one case by hand first.
- FAIL on some cases of an op: a real suspect. Take the case from
  `.pq-verify/work/difftest-<scheme>/report.txt`, rerun it alone, and compare with the expected
  value's source (the ACVP tgId and tcId, or the oracle). Then add it to `.pq-verify/REPORT.md`.
- A negative control `NOT CAUGHT`: the test no longer proves anything. Stop and fix the harness.
- NOW-PASSES on a known finding: the library changed. Confirm the fix, update
  `.pq-verify/REPORT.md`, and remove the id from `known-fails.txt`.
- Never edit expected values, drop cases, or add ids to `known-fails.txt` to get a pass. Only a
  confirmed finding goes there.
