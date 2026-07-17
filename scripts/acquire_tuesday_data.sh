#!/usr/bin/env bash
# Fetches Tuesday's raw CICIDS2017 pcap + the official label CSV.
#
# IMPORTANT: run this on a machine with open internet access, not inside
# this repo's Claude Code remote session -- that session's egress policy
# denies non-allowlisted hosts (including cicresearch.ca / 205.174.165.80),
# by 403. Run locally, then either commit the resulting data/processed/
# vectors (small) or hand the repo a way to pull data/raw/ separately --
# do not commit raw .pcap/.csv, see .gitignore.
#
# Usage: scripts/acquire_tuesday_data.sh [output_dir]
set -euo pipefail

OUT_DIR="${1:-data/raw}"
BASE_URL="http://205.174.165.80/CICDataset/CIC-IDS-2017/Dataset"
PCAP_URL="${BASE_URL}/PCAPs/Tuesday-WorkingHours.pcap"
LABELS_ZIP_URL="${BASE_URL}/GeneratedLabelledFlows.zip"

mkdir -p "$OUT_DIR"
cd "$OUT_DIR"

echo "==> Downloading Tuesday's raw pcap (several GB, this will take a while)"
curl -fL --retry 3 -o Tuesday-WorkingHours.pcap "$PCAP_URL"

echo "==> Downloading GeneratedLabelledFlows.zip (contains the label CSVs for all 5 days)"
curl -fL --retry 3 -o GeneratedLabelledFlows.zip "$LABELS_ZIP_URL"

echo "==> Extracting Tuesday's label CSV"
unzip -o GeneratedLabelledFlows.zip -d GeneratedLabelledFlows_extracted >/dev/null
TUESDAY_CSV=$(find GeneratedLabelledFlows_extracted -iname "Tuesday-WorkingHours*.csv" | head -n1)
if [ -z "$TUESDAY_CSV" ]; then
    echo "ERROR: could not find a Tuesday-WorkingHours*.csv inside the extracted zip." >&2
    echo "The zip's internal folder layout may have changed -- inspect GeneratedLabelledFlows_extracted/ manually." >&2
    exit 1
fi
cp "$TUESDAY_CSV" Tuesday-WorkingHours.pcap_ISCX.csv

echo "==> Done."
echo "    Raw pcap:  $OUT_DIR/Tuesday-WorkingHours.pcap"
echo "    Label CSV: $OUT_DIR/Tuesday-WorkingHours.pcap_ISCX.csv"
echo ""
echo "Note: malicious traffic (FTP-Patator / SSH-Patator) starts appearing"
echo "well into the file -- reported at roughly packet/sample #3,500,000 in"
echo "prior preprocessing. Useful for sanity-checking extraction coverage,"
echo "e.g. by running with --max-packets past that point first."
