from datetime import datetime, timezone

import pandas as pd

from agentic_ids.features.extractor import extract_flows
from agentic_ids.features.label_join import join_labels
from tests.conftest import T0


def _write_synthetic_csv(path, rows):
    # Mimic real CICIDS2017 CSVs: leading space on most headers, coarse
    # (minute-granularity, 12-hour) timestamps, and an unrelated extra column.
    header = (
        "Flow ID, Source IP, Source Port, Destination IP, Destination Port,"
        " Protocol, Timestamp, Flow Duration, Label\n"
    )
    lines = [header]
    for r in rows:
        lines.append(
            f"{r['flow_id']},{r['src_ip']},{r['src_port']},{r['dst_ip']},{r['dst_port']},"
            f"{r['protocol']},{r['timestamp']},1234,{r['label']}\n"
        )
    path.write_text("".join(lines))


def test_join_labels_matches_by_tuple_and_time(synthetic_pcap, tmp_path):
    flows = extract_flows(synthetic_pcap)

    tcp_ts = datetime.fromtimestamp(T0, tz=timezone.utc).strftime("%m/%d/%Y %I:%M %p")
    udp_ts = datetime.fromtimestamp(T0 + 1.0, tz=timezone.utc).strftime("%m/%d/%Y %I:%M %p")

    csv_path = tmp_path / "labels.csv"
    _write_synthetic_csv(
        csv_path,
        [
            {
                "flow_id": "unused-by-loader",
                "src_ip": "10.0.0.1",
                "src_port": 1234,
                "dst_ip": "10.0.0.2",
                "dst_port": 80,
                "protocol": 6,
                "timestamp": tcp_ts,
                "label": "BENIGN",
            },
            {
                "flow_id": "unused-by-loader",
                "src_ip": "10.0.0.3",
                "src_port": 5000,
                "dst_ip": "10.0.0.4",
                "dst_port": 53,
                "protocol": 17,
                "timestamp": udp_ts,
                "label": "PortScan",
            },
        ],
    )

    labeled = join_labels(flows, csv_path, tolerance_seconds=120.0)

    tcp_row = labeled[labeled["Protocol"] == 6].iloc[0]
    udp_row = labeled[labeled["Protocol"] == 17].iloc[0]
    assert tcp_row["Label"] == "BENIGN"
    assert tcp_row["label_match_confidence"] == "exact_tuple_time"
    assert udp_row["Label"] == "PortScan"


def test_join_labels_reports_unmatched(synthetic_pcap, tmp_path):
    flows = extract_flows(synthetic_pcap)
    csv_path = tmp_path / "labels.csv"
    _write_synthetic_csv(
        csv_path,
        [
            {
                "flow_id": "unused-by-loader",
                "src_ip": "192.168.1.1",
                "src_port": 9999,
                "dst_ip": "192.168.1.2",
                "dst_port": 443,
                "protocol": 6,
                "timestamp": datetime.fromtimestamp(T0, tz=timezone.utc).strftime("%m/%d/%Y %I:%M %p"),
                "label": "BENIGN",
            }
        ],
    )

    labeled = join_labels(flows, csv_path, tolerance_seconds=120.0)
    assert labeled["Label"].isna().all()
    assert (labeled["label_match_confidence"] == "unmatched").all()
