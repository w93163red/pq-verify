#!/usr/bin/env bash
# Differential test of one implementation against NIST ACVP vectors and this repo's oracles.
#
# usage: ADAPTER='<command>' difftest/run.sh ALG [cases.py options]
#   ALG        mlkem, mldsa, slhdsa, lms or xmss
#   ADAPTER    command that speaks the protocol in difftest/HARNESS.md
#              (default: the Python adapter over this repo's own oracles)
#   TARGET_SRC, TARGET_PIN   a git repository and the full commit SHA to test. run.sh exports
#              that commit with `git archive` into $B/src, so uncommitted edits never leak in.
#   TARGET_COPY  instead of the two above: a directory to copy into $B/src as is (used for the
#              planted-bug copy, which is not a commit).
#   EXTRA_CASES  a TSV file of hand-made cases in the cases.py format (lines starting with # are
#              ignored), appended to the generated cases. ONLY_EXTRA=1 runs those cases alone
#              (the negative controls are then built from them).
#   KNOWN_FAILS  a file of case ids (one per line) that are confirmed findings; they print KNOWN
#              and do not fail the run, and print NOW-PASSES once they pass.
#   BUILD      command run with $B as its working directory after the copy, for example to
#              compile the harness against $B/src. BUILD and ADAPTER see PQV_TARGET (= $B/src),
#              PQV_BUILD (= $B) and PQV_REPO (the repository: PQV_REPO if set, else TARGET_SRC,
#              else the directory run.sh was started from). Refer to the harness as
#              "$PQV_REPO/.pq-verify/harness/...", never by a relative path. ADAPTER runs in the
#              directory run.sh was started from.
#
# DIFFTEST_BUILD sets the output directory (default $PQ_VERIFY_WORK/difftest).
# Writes cases.tsv, results.txt, report.txt and run.out in $B. Then runs negative controls that
# must FAIL: one case with its expected value changed, and for every op one case with an input
# changed and the old expected value kept. Exit status 0 only if every case passed and every
# negative control failed.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
ALG=${1:?usage: ADAPTER=... difftest/run.sh mlkem|mldsa|slhdsa|lms|xmss [cases.py options]}; shift
B=${DIFFTEST_BUILD:-${PQ_VERIFY_WORK:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/work}/difftest}
rm -rf "$B"; mkdir -p "$B"
exec > >(tee "$B/run.out") 2>&1

ACVP=${PQ_VERIFY_SOURCES:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/sources}/ACVP-Server
echo "ACVP-Server $(git -C "$ACVP" rev-parse HEAD) | $(python3 --version)"
if [ -n "${TARGET_COPY:-}" ]; then
  mkdir -p "$B/src"
  cp -a "$TARGET_COPY"/. "$B/src"/
  echo "target: copy of $TARGET_COPY in $B/src (not a pinned commit)"
elif [ -n "${TARGET_SRC:-}" ]; then
  : "${TARGET_PIN:?set TARGET_PIN to the full commit SHA you are testing}"
  git -C "$TARGET_SRC" cat-file -e "$TARGET_PIN^{commit}" || { echo "$TARGET_PIN is not a commit in $TARGET_SRC"; exit 1; }
  mkdir -p "$B/src"
  git -C "$TARGET_SRC" archive "$TARGET_PIN" | tar -x -C "$B/src"
  echo "target $TARGET_PIN (clean copy in $B/src)"
fi
export PQV_TARGET="$B/src" PQV_BUILD="$B" PQV_REPO="${PQV_REPO:-${TARGET_SRC:-$PWD}}"
if [ -n "${BUILD:-}" ]; then (cd "$B" && bash -c "$BUILD") || { echo "BUILD failed"; exit 1; }; fi
ADAPTER=${ADAPTER:-python3 -I $HERE/adapters/python/adapter.py}
echo "adapter: $ADAPTER"

echo "######## cases"
if [ "${ONLY_EXTRA:-0}" = 1 ]; then : > "$B/cases.tsv"; else python3 -I "$HERE/cases.py" "$ALG" "$@" > "$B/cases.tsv"; fi
if [ -n "${EXTRA_CASES:-}" ]; then
  grep -v '^#' "$EXTRA_CASES" | grep . >> "$B/cases.tsv"
  echo "added $(grep -v '^#' "$EXTRA_CASES" | grep -c .) hand-made cases from $EXTRA_CASES"
fi
cut -f2 "$B/cases.tsv" | sort | uniq -c

echo "######## run"
status=0
if ! cut -f2-4 "$B/cases.tsv" | bash -c "$ADAPTER" > "$B/results.txt"; then
  echo "the adapter exited nonzero"; status=1
fi
python3 -I "$HERE/compare.py" check "$B/cases.tsv" "$B/results.txt" "${KNOWN_FAILS:-}" > "$B/report.txt" || status=1
grep -E '^(FAIL|KNOWN|NOW-PASSES|HARNESS|op |TOTAL)' "$B/report.txt" | tail -60
grep -q '^TOTAL pass 0 ' "$B/report.txt" && { echo "no case passed: check the adapter and the op names"; status=1; }

echo "######## negative controls (each must FAIL): one changed expected value, one changed input per op"
python3 -I "$HERE/compare.py" negatives "$B/cases.tsv" "$B/results.txt" > "$B/neg.tsv"
[ "$(wc -l < "$B/neg.tsv")" -ge 2 ] || { echo "could not build the negative controls"; status=1; }
while IFS= read -r neg; do
  printf '%s\n' "$neg" > "$B/neg1.tsv"
  cut -f2-4 "$B/neg1.tsv" | bash -c "$ADAPTER" > "$B/neg1.out" || true
  if python3 -I "$HERE/compare.py" check "$B/neg1.tsv" "$B/neg1.out" > /dev/null; then
    echo "NOT CAUGHT $(cut -f1 "$B/neg1.tsv")"; status=1
  else
    echo "caught $(cut -f1 "$B/neg1.tsv")"
  fi
done < "$B/neg.tsv"
known=$(grep -c '^KNOWN ' "$B/report.txt" || true)
[ "$known" -gt 0 ] && echo "note: $known known findings still fail (KNOWN lines above)"
if [ "$status" = 0 ]; then echo "RESULT: all cases passed and every negative control failed as it must"
else echo "RESULT: FAIL (see FAIL lines above and $B/report.txt)"; fi
exit "$status"
