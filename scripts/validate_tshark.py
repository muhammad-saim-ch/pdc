#!/usr/bin/env python3
"""
Cross-validate bin/seq_aggregator against tshark and Scapy ground truth.
Generates a small multi-protocol PCAP (IPv4, IPv6, TCP, UDP, ICMP, VLAN, ARP),
runs seq_aggregator, and compares every 5-tuple flow's packet and byte counts
with tshark's decoded output.
"""

import csv
import os
import subprocess
import sys
from collections import defaultdict

from scapy.all import ARP, Dot1Q, Ether, ICMP, IP, IPv6, Raw, TCP, UDP, wrpcap


def generate_validation_pcap(path: str) -> None:
    pkts = []
    # 1. IPv4 TCP flow (3 packets)
    for i in range(3):
        pkts.append(
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="10.0.0.1", dst="192.168.1.10")
            / TCP(sport=50001, dport=443, flags="PA" if i else "S")
            / Raw(load=b"A" * (50 + i * 20))
        )
    # 2. Reverse IPv4 TCP flow (2 packets)
    for i in range(2):
        pkts.append(
            Ether(src="66:77:88:99:aa:bb", dst="00:11:22:33:44:55")
            / IP(src="192.168.1.10", dst="10.0.0.1")
            / TCP(sport=443, dport=50001, flags="A")
            / Raw(load=b"B" * 40)
        )
    # 3. IPv4 UDP flow (4 packets)
    for i in range(4):
        pkts.append(
            Ether()
            / IP(src="10.0.0.2", dst="8.8.8.8")
            / UDP(sport=5353, dport=53)
            / Raw(load=b"DNSQUERY" * (i + 1))
        )
    # 4. IPv4 ICMP flow (2 packets)
    for _ in range(2):
        pkts.append(
            Ether()
            / IP(src="10.0.0.3", dst="10.0.0.4")
            / ICMP()
            / Raw(load=b"PINGDATA")
        )
    # 5. VLAN-tagged (802.1Q) IPv4 TCP flow (2 packets)
    for _ in range(2):
        pkts.append(
            Ether()
            / Dot1Q(vlan=100)
            / IP(src="172.16.0.5", dst="172.16.0.6")
            / TCP(sport=12345, dport=80, flags="S")
            / Raw(load=b"GET / HTTP/1.1\r\n")
        )
    # 6. IPv6 TCP flow (2 packets)
    for _ in range(2):
        pkts.append(
            Ether()
            / IPv6(src="fd00::1", dst="fd00::2")
            / TCP(sport=60000, dport=8080, flags="S")
            / Raw(load=b"IPv6Payload")
        )
    # 7. IPv6 UDP flow (2 packets)
    for _ in range(2):
        pkts.append(
            Ether()
            / IPv6(src="fd00::3", dst="fd00::4")
            / UDP(sport=9000, dport=9001)
            / Raw(load=b"UDP6")
        )
    # 8. Non-IP ARP packet (should be counted in total_packets, skipped from IP flows)
    pkts.append(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(psrc="10.0.0.1", pdst="10.0.0.2"))

    # Assign monotonically increasing timestamps
    ts = 1700000000.0
    for p in pkts:
        p.time = ts
        ts += 0.001

    os.makedirs(os.path.dirname(path), exist_ok=True)
    wrpcap(path, pkts)


def tshark_flows(pcap_path: str):
    cmd = [
        "tshark", "-r", pcap_path, "-T", "fields",
        "-e", "frame.len",
        "-e", "ip.src", "-e", "ip.dst", "-e", "ip.proto",
        "-e", "ipv6.src", "-e", "ipv6.dst", "-e", "ipv6.nxt",
        "-e", "tcp.srcport", "-e", "tcp.dstport",
        "-e", "udp.srcport", "-e", "udp.dstport",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    flows = defaultdict(lambda: [0, 0])  # (packets, bytes)
    total_pkts = 0
    ip_pkts = 0
    proto_map = {"1": "ICMP", "6": "TCP", "17": "UDP", "58": "ICMPv6"}

    for line in res.stdout.strip().splitlines():
        if not line:
            continue
        total_pkts += 1
        cols = line.split("\t")
        while len(cols) < 11:
            cols.append("")
        frame_len = int(cols[0])
        ip4_s, ip4_d, ip4_p = cols[1], cols[2], cols[3]
        ip6_s, ip6_d, ip6_p = cols[4], cols[5], cols[6]
        tcp_sp, tcp_dp = cols[7], cols[8]
        udp_sp, udp_dp = cols[9], cols[10]

        if ip4_s:
            src_ip, dst_ip, proto_num = ip4_s, ip4_d, ip4_p
        elif ip6_s:
            src_ip, dst_ip, proto_num = ip6_s, ip6_d, ip6_p
        else:
            continue

        ip_pkts += 1
        proto = proto_map.get(proto_num, proto_num)
        sp = int(tcp_sp) if tcp_sp else (int(udp_sp) if udp_sp else 0)
        dp = int(tcp_dp) if tcp_dp else (int(udp_dp) if udp_dp else 0)
        key = (src_ip, dst_ip, sp, dp, proto)
        flows[key][0] += 1
        flows[key][1] += frame_len

    return total_pkts, ip_pkts, flows


def main():
    pcap_path = "data/validation.pcap"
    csv_path = "results/validation_flows.csv"
    os.makedirs("results", exist_ok=True)

    print("[1/3] Generating Scapy validation PCAP...")
    generate_validation_pcap(pcap_path)

    print("[2/3] Running bin/seq_aggregator...")
    agg_res = subprocess.run(
        ["./bin/seq_aggregator", "-i", pcap_path, "-o", csv_path],
        capture_output=True, text=True, check=True
    )
    print(agg_res.stdout)

    print("[3/3] Cross-checking every 5-tuple flow against tshark...")
    t_total, t_ip, t_flows = tshark_flows(pcap_path)

    seq_flows = {}
    with open(csv_path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            key = (
                row["src_ip"],
                row["dst_ip"],
                int(row["src_port"]),
                int(row["dst_port"]),
                row["protocol"],
            )
            seq_flows[key] = [int(row["packets"]), int(row["bytes"])]

    assert len(seq_flows) == len(t_flows), (
        f"Flow count mismatch: seq={len(seq_flows)} vs tshark={len(t_flows)}"
    )
    for k, v in t_flows.items():
        assert k in seq_flows, f"Missing flow in seq_aggregator: {k}"
        assert seq_flows[k] == v, (
            f"Stats mismatch for {k}: seq={seq_flows[k]} vs tshark={v}"
        )

    seq_ip_pkts = sum(v[0] for v in seq_flows.values())
    assert seq_ip_pkts == t_ip, f"IP packet count mismatch: seq={seq_ip_pkts} vs tshark={t_ip}"

    print(f"VALIDATION PASSED: {len(seq_flows)} flows, {seq_ip_pkts} IP packets ({t_total} total frames) match tshark 100%.")


if __name__ == "__main__":
    main()
