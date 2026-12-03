#!/usr/bin/env bash
# Rerun the pq-verify conformance check for <scheme> on this repository.
# usage: .pq-verify/rerun.sh [commit]      (default: HEAD)
# Needs the pq-verify skill: set PQ_VERIFY_HOME to its directory. Without it, the common skill
# and plugin directories below are searched.
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
PQV=${PQ_VERIFY_HOME:-}
if [ -z "$PQV" ]; then
  for d in "$HOME/.claude/skills/pq-verify" "$HOME/.agents/skills/pq-verify" \
           "${CODEX_HOME:-$HOME/.codex}/skills/pq-verify" \
           "$HOME"/.claude/plugins/cache/*/pq-verify/*/skills/pq-verify \
           "${CODEX_HOME:-$HOME/.codex}"/plugins/cache/*/pq-verify/*/skills/pq-verify; do
    [ -f "$d/SKILL.md" ] && PQV=$d
  done
fi
[ -n "$PQV" ] && [ -f "$PQV/difftest/run.sh" ] || { echo "pq-verify not found: set PQ_VERIFY_HOME"; exit 1; }
COMMIT=$(git -C "$REPO" rev-parse "${1:-HEAD}")
export PQV_REPO="$REPO"   # BUILD and ADAPTER refer to the harness as "$PQV_REPO/.pq-verify/harness/..."
export PQ_VERIFY_WORK="$REPO/.pq-verify/work"
python3 -I "$PQV/fetch/sources.py" ACVP-Server > /dev/null
TARGET_SRC="$REPO" TARGET_PIN="$COMMIT" \
BUILD='<build command from step 5, using "$PQV_REPO", "$PQV_TARGET" and "$PQV_BUILD">' \
ADAPTER='<harness command from step 5, using "$PQV_REPO" or "$PQV_BUILD">' \
EXTRA_CASES="$REPO/.pq-verify/runs/<scheme>/hand-cases.tsv" \
KNOWN_FAILS="$REPO/.pq-verify/runs/<scheme>/known-fails.txt" \
DIFFTEST_BUILD="$REPO/.pq-verify/work/difftest-<scheme>" \
  "$PQV/difftest/run.sh" <scheme> <cases options>
