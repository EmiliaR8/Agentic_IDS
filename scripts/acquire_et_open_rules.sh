#!/usr/bin/env bash
# Fetches the ET Open ruleset via suricata-update (the standard/recommended
# tool for this, bundled with the suricata apt package).
#
# IMPORTANT: run this on a machine with open internet access, not inside
# this repo's Claude Code remote session -- that session's egress policy
# denies rules.emergingthreats.net by 403, same as the CICIDS2017 dataset
# host (see scripts/acquire_tuesday_data.sh for the same caveat).
#
# Usage: scripts/acquire_et_open_rules.sh [output_dir]
set -euo pipefail

OUT_DIR="${1:-config/rules}"
mkdir -p "$OUT_DIR"

if ! command -v suricata-update >/dev/null 2>&1; then
    echo "ERROR: suricata-update not found. Install suricata first: apt-get install suricata" >&2
    exit 1
fi

echo "==> Enabling the ET Open source"
suricata-update enable-source et/open

echo "==> Downloading + compiling the ruleset"
suricata-update --no-test --output "$OUT_DIR"

echo "==> Done. Rules written to: $OUT_DIR"
echo "    (suricata_tool.run_suricata's default rules_path points here)"
