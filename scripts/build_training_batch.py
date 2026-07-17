#!/usr/bin/env python3
"""Build a labeled flow-feature training batch from a raw .pcap + CICIDS2017 CSV.

Run this wherever you have the raw pcap on disk (see
scripts/acquire_tuesday_data.sh). Output is a parquet file of flow feature
vectors with a Label column, ready for classifier/drift-detector training --
no CSV-derived features are embedded, only the joined ground-truth label.

Example:
    python scripts/build_training_batch.py \\
        --pcap data/raw/Tuesday-WorkingHours.pcap \\
        --labels-csv data/raw/Tuesday-WorkingHours.pcap_ISCX.csv \\
        --out data/processed/tuesday_flows.parquet
"""

import argparse
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from agentic_ids.features.extractor import extract_flows  # noqa: E402
from agentic_ids.features.label_join import join_labels  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", required=True, type=Path)
    parser.add_argument("--labels-csv", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument(
        "--max-packets",
        type=int,
        default=None,
        help="Cap on packets read from the pcap -- useful for a quick smoke run "
        "before committing to the full multi-GB file.",
    )
    parser.add_argument("--tolerance-seconds", type=float, default=120.0)
    parser.add_argument("--drop-unmatched", action="store_true", help="Drop flows with no joined label.")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    log = logging.getLogger("build_training_batch")

    log.info("Extracting flows from %s", args.pcap)
    flows = extract_flows(args.pcap, max_packets=args.max_packets)
    log.info("Extracted %d flows", len(flows))

    log.info("Joining labels from %s", args.labels_csv)
    labeled = join_labels(flows, args.labels_csv, tolerance_seconds=args.tolerance_seconds)

    if args.drop_unmatched:
        before = len(labeled)
        labeled = labeled[labeled["Label"].notna()].reset_index(drop=True)
        log.info("Dropped %d unmatched flows (%d remain)", before - len(labeled), len(labeled))

    log.info("Label distribution:\n%s", labeled["Label"].value_counts(dropna=False).to_string())

    args.out.parent.mkdir(parents=True, exist_ok=True)
    labeled.to_parquet(args.out, index=False)
    log.info("Wrote %d rows to %s", len(labeled), args.out)


if __name__ == "__main__":
    main()
