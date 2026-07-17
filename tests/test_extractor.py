from agentic_ids.features.extractor import extract_flows
from agentic_ids.features.schema import ALL_COLUMNS


def test_extract_flows_columns(synthetic_pcap):
    df = extract_flows(synthetic_pcap)
    assert list(df.columns) == ALL_COLUMNS


def test_extract_flows_splits_by_five_tuple(synthetic_pcap):
    df = extract_flows(synthetic_pcap)
    assert len(df) == 2
    assert set(df["Protocol"]) == {6, 17}


def test_tcp_flow_packet_counts_and_direction(synthetic_pcap):
    df = extract_flows(synthetic_pcap)
    tcp = df[df["Protocol"] == 6].iloc[0]
    assert tcp["Flow ID"] == "10.0.0.1-10.0.0.2-1234-80-6"
    assert tcp["Total Fwd Packets"] == 4
    assert tcp["Total Backward Packets"] == 2
    assert tcp["Init_Win_bytes_forward"] == 8192
    assert tcp["Init_Win_bytes_backward"] == 4096


def test_tcp_flow_flag_counts(synthetic_pcap):
    df = extract_flows(synthetic_pcap)
    tcp = df[df["Protocol"] == 6].iloc[0]
    assert tcp["SYN Flag Count"] == 2
    assert tcp["FIN Flag Count"] == 1
    assert tcp["ACK Flag Count"] == 5


def test_udp_flow_has_no_tcp_flags(synthetic_pcap):
    df = extract_flows(synthetic_pcap)
    udp = df[df["Protocol"] == 17].iloc[0]
    assert udp["Flow ID"] == "10.0.0.3-10.0.0.4-5000-53-17"
    assert udp["SYN Flag Count"] == 0
    assert udp["Total Fwd Packets"] == 1
    assert udp["Total Backward Packets"] == 1


def test_activity_timeout_splits_idle_flow(synthetic_pcap):
    # a 3rd, isolated packet on the same 5-tuple as the TCP flow but far later
    # in time should become its own flow once past the activity timeout.
    from scapy.all import IP, TCP, wrpcap, rdpcap

    pkts = rdpcap(str(synthetic_pcap))
    late = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="S", seq=100, window=8192)
    late.time = pkts[0].time + 1000  # far beyond default 120s activity timeout
    pkts.append(late)
    out_path = synthetic_pcap.parent / "with_late_packet.pcap"
    wrpcap(str(out_path), pkts)

    df = extract_flows(out_path)
    tcp_flows = df[(df["Protocol"] == 6)]
    assert len(tcp_flows) == 2
