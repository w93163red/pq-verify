"""Check that a screening table has one row with a valid verdict for every marker of a checklist.

usage: python3 -I check_screening.py CHECKLIST.md SCREENING.md

Markers are the ids in the checklist's tables (| K2 | ...) and lists (- V5 ...). Each one must
appear as a row (| V5 | ... |) of SCREENING.md whose verdict column holds one of the verdicts
of TEMPLATE.md. Rows for parts the implementation does not have stay, with `not-applicable`.
Prints the missing and malformed markers and exits 1, or prints OK and exits 0.
"""
import re
import sys

VERDICTS = ('matches-final', 'drift', 'mismatch', 'missing-check', 'not-applicable', 'unclear')
ID = r'[A-Z]{1,3}[0-9]{1,2}[a-z]?'


def markers(checklist):
    ids = []
    for ln in open(checklist, encoding='utf-8'):
        m = re.match(rf'^\| ({ID}) \|', ln) or re.match(rf'^- ({ID}) ', ln)
        if m and m.group(1) not in ids:
            ids.append(m.group(1))
    return ids


def rows(screening):
    """marker -> list of verdict cells. The verdict is the 4th column of TEMPLATE.md's table."""
    found = {}
    for ln in open(screening, encoding='utf-8'):
        cells = [c.strip() for c in ln.strip().strip('|').split('|')]
        if len(cells) >= 4 and re.fullmatch(ID, cells[0].strip('`*')):
            found.setdefault(cells[0].strip('`*'), []).append(cells[3].strip('`* '))
    return found


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    want, got = markers(sys.argv[1]), rows(sys.argv[2])
    if not want:
        print(f'no markers found in {sys.argv[1]}')
        return 2
    missing = [i for i in want if i not in got]
    bad = [f'{i} ({v!r})' for i in want if i in got for v in got[i] if not v.startswith(VERDICTS)]
    for i in missing:
        print(f'MISSING {i}: add a row with a verdict, or `not-applicable` if the code has no such part')
    for b in bad:
        print(f'BAD-VERDICT {b}: use one of {", ".join(VERDICTS)}')
    if missing or bad:
        print(f'screening incomplete: {len(missing)} missing, {len(bad)} bad verdicts, of {len(want)} markers')
        return 1
    print(f'OK: all {len(want)} markers of {sys.argv[1].rsplit("/", 1)[-1]} have a row with a verdict')
    return 0


if __name__ == '__main__':
    sys.exit(main())
