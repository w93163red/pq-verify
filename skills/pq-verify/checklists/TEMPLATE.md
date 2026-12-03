# Screening output template

Write one block for each implementation and commit you screen. Read the code against one checklist in this directory, then fill one row per marker of that checklist. Keep rows for markers that do not apply, with the verdict `not-applicable`.

```
### <implementation name> @ <full commit SHA>
Checklist: <checklist file name>
<header lines that the checklist asks for, for example version labels, parameter sets and interfaces>
Test files in the implementation: <KAT or ACVP files and the spec version they look like, or none>

| marker | value found | file:line | verdict | test that would confirm it |
|---|---|---|---|---|
| <id> | <what the code does, in a few words> | <path>:<line or range> | <verdict> | <concrete input and expected output, or "-"> |

Suspects: <none, or one line per row whose verdict is drift, mismatch or missing-check>
```

## Columns

| column | what to write |
|---|---|
| marker | The marker or check id from the checklist, for example `K2`, `V5` or `X10`. |
| value found | The value or behaviour the code has, stated so a reader can compare it with the checklist's spec value. |
| file:line | A file and line range you read yourself, at the commit in the block header. Use more than one location when the value is spread out. |
| verdict | One of the values below. |
| test that would confirm it | The smallest test that would show the verdict is right. Name the input (an ACVP group, an RFC test case, or a crafted input) and the output the spec requires. Write `-` for `matches-final` rows with nothing left to check. |

## Verdicts

| verdict | meaning |
|---|---|
| `matches-final` | The code matches the final standard: FIPS 203, 204 or 205, or RFC 8554 and RFC 8391 with the SP 800-208 rules. |
| `drift` | The code matches an earlier version (a draft or a round submission). Name the version, for example `drift (ipd)`. |
| `mismatch` | The code accepts an input the spec rejects, rejects an input the spec accepts, or returns a different output. Give the input that shows it. |
| `missing-check` | A check from the checklist is absent, but the spec leaves it to the caller, or the code fails closed where the spec rejects. Say which. |
| `not-applicable` | The implementation does not have this part, for example no HSS or no pre-hash interface. |
| `unclear` | You could not find the code. Say what you searched for. |

## Rules

- A verdict from reading code is a suspect until a test confirms it. Passing ACVP or agreeing with an oracle means "tested, no mismatch found", not "proved equal".
- Every value found cites a file and line you read. Do not infer a value from a comment, a function name or documentation.
- Name the implementation's own KAT or ACVP test files and say which spec version and parameter sets they look like. Do not treat them as evidence for a verdict.
- Record input checks separately from version markers. A version label says which spec the code follows. A missing check is a separate row.
