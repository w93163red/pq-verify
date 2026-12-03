#!/usr/bin/env bash
# usage: fetch/refs.sh
# Downloads the spec texts into $PQ_VERIFY_REFS (default ~/.cache/pq-verify/refs), checks their SHA-256, and
# converts the NIST PDFs with `pdftotext -layout` (poppler-utils). The validators
# and the checklists cite line numbers in these text files. Safe to rerun.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${PQ_VERIFY_REFS:-${PQ_VERIFY_CACHE:-$HOME/.cache/pq-verify}/refs}
mkdir -p "$OUT"
command -v pdftotext >/dev/null || { echo "pdftotext not found (install poppler-utils)"; exit 1; }

while read -r name sha url; do
  if [ ! -f "$OUT/$name" ] || ! echo "$sha  $OUT/$name" | sha256sum -c --quiet - 2>/dev/null; then
    curl -fsSL --retry 3 -o "$OUT/$name.part" "$url"
    mv "$OUT/$name.part" "$OUT/$name"
  fi
  echo "$sha  $OUT/$name" | sha256sum -c --quiet - || { echo "checksum mismatch: $name (the publisher may have revised it)"; exit 1; }
  case $name in
    NIST.FIPS.*.pdf) n=${name#NIST.FIPS.}; pdftotext -layout "$OUT/$name" "$OUT/fips${n%.pdf}.txt" ;;
    NIST.SP.800-208.pdf) pdftotext -layout "$OUT/$name" "$OUT/sp800-208.txt" ;;
  esac
  echo "ok $name"
done <<'EOF'
NIST.FIPS.203.pdf fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
NIST.FIPS.204.pdf 57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf
NIST.FIPS.205.pdf 8ef34228276f3386d23cb0da8c14592b8cfb0db3358016bba64df7a004f8d13d https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf
NIST.SP.800-208.pdf 9ac6bee3da878e883874847b40f80d2265d6268385d8201f866581437533465f https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf
rfc8554.txt d5bfdbd457dfe7bc5f67cc1f62482999c2f55bf8033f2af56da323f2ffc2c055 https://www.rfc-editor.org/rfc/rfc8554.txt
rfc8391.txt 1c9af7d63cd9ba38f6be8c72bb91f56d83fcce8e158c6da89782df727130106e https://www.rfc-editor.org/rfc/rfc8391.txt
EOF
ls -1 "$OUT"
