"""Join ground-truth labels from the official CICIDS2017 CSV onto flows we
extracted ourselves from the raw .pcap.

We use the CSV *only* as a label source (via 5-tuple + nearest timestamp).
No CSV-derived feature columns are read or used -- every feature column in
the training/inference vectors comes from our own extractor
(`agentic_ids.features.extractor`).

Caveat: CICIDS2017's published CSVs are known to have (a) inconsistent
timestamp formats/granularity across releases and (b) a leading space on
most header names (a quirk of the original CICFlowMeter CSV writer). Both
are handled defensively below since we can't pin down the exact file
without a copy in hand -- match quality is reported at the end so the join
can be sanity-checked against real data.
"""

import logging
from pathlib import Path

import pandas as pd

logger = logging.getLogger(__name__)

_CSV_TUPLE_COLUMNS = {
    "Source IP": "Source IP",
    "Destination IP": "Destination IP",
    "Source Port": "Source Port",
    "Destination Port": "Destination Port",
    "Protocol": "Protocol",
    "Timestamp": "Timestamp",
    "Label": "Label",
}


def _flow_id_vectorized(src_ip: pd.Series, dst_ip: pd.Series, src_port: pd.Series, dst_port: pd.Series, protocol: pd.Series) -> pd.Series:
    return (
        src_ip.astype(str)
        + "-"
        + dst_ip.astype(str)
        + "-"
        + src_port.astype(str)
        + "-"
        + dst_port.astype(str)
        + "-"
        + protocol.astype(str)
    )


def load_csv_labels(csv_path: str | Path) -> pd.DataFrame:
    """Load only the identifying columns + Label from a CICIDS2017 CSV.

    Reconstructs Flow ID from the 5-tuple columns ourselves rather than
    trusting the CSV's own `Flow ID` field, so it's built the exact same
    way as our extractor's Flow ID (known inconsistencies exist in the
    original field across CICIDS2017 releases).
    """
    raw = pd.read_csv(csv_path, low_memory=False)
    raw.columns = [c.strip() for c in raw.columns]

    missing = [c for c in _CSV_TUPLE_COLUMNS if c not in raw.columns]
    if missing:
        raise ValueError(
            f"CSV at {csv_path} is missing expected columns {missing}; "
            f"available columns: {list(raw.columns)[:15]}..."
        )

    df = raw[list(_CSV_TUPLE_COLUMNS)].copy()
    df["Label"] = df["Label"].astype(str).str.strip()
    df["Timestamp"] = pd.to_datetime(df["Timestamp"], errors="coerce")
    if df["Timestamp"].isna().any():
        n_bad = int(df["Timestamp"].isna().sum())
        logger.warning("%d/%d CSV rows had an unparseable Timestamp", n_bad, len(df))

    df["Flow ID"] = _flow_id_vectorized(
        df["Source IP"], df["Destination IP"], df["Source Port"], df["Destination Port"], df["Protocol"]
    )
    df["Flow ID Reversed"] = _flow_id_vectorized(
        df["Destination IP"], df["Source IP"], df["Destination Port"], df["Source Port"], df["Protocol"]
    )
    return df[["Flow ID", "Flow ID Reversed", "Timestamp", "Label"]]


def _asof_join_by_flow_id(
    flows: pd.DataFrame,
    labels: pd.DataFrame,
    flow_id_col: str,
    tolerance: pd.Timedelta,
) -> pd.Series:
    left = flows[[flow_id_col, "Timestamp"]].rename(columns={flow_id_col: "Flow ID"}).reset_index()
    left = left.sort_values("Timestamp")
    right = labels.sort_values("Timestamp")
    merged = pd.merge_asof(
        left,
        right,
        on="Timestamp",
        by="Flow ID",
        direction="nearest",
        tolerance=tolerance,
    )
    return merged.set_index("index")["Label"].reindex(flows.index)


def join_labels(
    flows: pd.DataFrame,
    csv_path: str | Path,
    tolerance_seconds: float = 120.0,
) -> pd.DataFrame:
    """Attach a Label column (+ a match-confidence column) to `flows`.

    `flows` must have "Flow ID" and "Timestamp" columns as produced by
    `extractor.extract_flows`. Two passes are tried per row:
      1. exact Flow ID match, nearest timestamp within tolerance
      2. same, but against the direction-reversed Flow ID (covers cases
         where our extractor and CICFlowMeter disagreed on which side sent
         the first packet)
    Rows still unmatched after both passes get Label=NaN and should be
    dropped before training.
    """
    flows = flows.copy()
    flows["Timestamp"] = pd.to_datetime(flows["Timestamp"])
    if flows["Timestamp"].dt.tz is not None:
        flows["Timestamp"] = flows["Timestamp"].dt.tz_localize(None)
    labels = load_csv_labels(csv_path)
    if labels["Timestamp"].dt.tz is not None:
        labels["Timestamp"] = labels["Timestamp"].dt.tz_localize(None)
    tolerance = pd.Timedelta(seconds=tolerance_seconds)

    label = _asof_join_by_flow_id(flows, labels, "Flow ID", tolerance)
    confidence = pd.Series("unmatched", index=flows.index, dtype="object")
    confidence[label.notna()] = "exact_tuple_time"

    unmatched = label.isna()
    if unmatched.any():
        # second pass: reversed tuple against the CSV's reversed-tuple column,
        # for cases where our extractor and CICFlowMeter disagreed on which
        # side sent the first packet.
        left_rev = flows.loc[unmatched, ["Flow ID", "Timestamp"]].reset_index()
        left_rev = left_rev.sort_values("Timestamp")
        right_rev = labels[["Flow ID Reversed", "Timestamp", "Label"]].rename(
            columns={"Flow ID Reversed": "Flow ID"}
        )
        merged_rev = pd.merge_asof(
            left_rev,
            right_rev.sort_values("Timestamp"),
            on="Timestamp",
            by="Flow ID",
            direction="nearest",
            tolerance=tolerance,
        )
        fallback_rev = merged_rev.set_index("index")["Label"].reindex(flows.loc[unmatched].index)
        label.loc[unmatched] = fallback_rev
        confidence.loc[unmatched & label.notna()] = "reversed_tuple_time"

    flows["Label"] = label
    flows["label_match_confidence"] = confidence

    match_rate = float(flows["Label"].notna().mean()) if len(flows) else 0.0
    logger.info(
        "Label join: %d/%d flows matched (%.1f%%)",
        int(flows["Label"].notna().sum()),
        len(flows),
        match_rate * 100,
    )
    return flows
