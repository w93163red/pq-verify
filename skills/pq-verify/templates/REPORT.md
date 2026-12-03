# Conformance report: <repository> <scheme(s)>

- Commit: `<full sha>` (working tree clean: yes/no)
- Implementation: <files and public entry points, with file:line>
- Standard: <FIPS 203 / FIPS 204 / FIPS 205 / RFC 8554 + SP 800-208 / RFC 8391 + SP 800-208>
- Toolchain: <compiler and version; Docker image digest if used>
- Reference: NIST ACVP-Server `<sha>`; oracle validation <command> ended with `<RESULT line>`

## Summary

<One paragraph: what was checked, how many cases ran per op, how many findings, and the one
thing the reader should act on first.>

| op | pass | fail | skip |
|---|---|---|---|
| <op> | <n> | <n> | <n> |

Negative controls: <neg-expect id> caught; neg-input caught for <each op>.
Planted bug: <file:line, the one-line change> was caught by <case ids>.

## Findings

### F1. <one-line statement of the mismatch>

- Verdict: CONFIRMED / REFUTED / COULD NOT TEST
- Spec: "<exact quote>" (<document> section <n>, Algorithm <n> step <n>)
- Code: `<path>:<line>`
- Reproduce: `<command>` with input `<op> <param> <args>`
- Expected: `<value>` (from <ACVP tgId/tcId, or oracle command, or spec text>)
- Actual: `<value>`

## Screening

<Copy of the table from .pq-verify/screening.md, or a link to it, with the suspects marked.>

## Not covered

- <UNSUPPORTED ops and why>
- <parameter sets or interfaces with no vectors and no oracle>
- <inputs ACVP does not reach that were not built by hand>

## Rerun

`<repo>/.pq-verify/rerun.sh` (or ask your agent to run the `verify-<scheme>-conformance` skill).
