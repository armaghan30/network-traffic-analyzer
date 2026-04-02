"""Tests for detection modules."""

import pytest
import pandas as pd
import numpy as np

from src.detection import syn_flood, port_scan, arp_spoof, dns_exfiltration, beaconing


def _make_df(records):
    """Helper to create a DataFrame with proper types."""
    df = pd.DataFrame(records)
    if "timestamp" in df.columns:
        df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df


class TestSynFlood:
    def test_detects_flood(self):
        base = pd.Timestamp("2024-01-01 00:00:00")
        records = [
            {"timestamp": base + pd.Timedelta(milliseconds=i * 10),
             "src_ip": "10.0.0.50", "dst_ip": "10.0.0.100",
             "tcp_flags": "S", "protocol": "TCP",
             "src_port": 1000 + i, "dst_port": 80,
             "packet_length": 60, "dns_query": None,
             "arp_op": None, "arp_src_mac": None, "arp_src_ip": None, "arp_dst_ip": None}
            for i in range(150)
        ]
        df = _make_df(records)
        alerts = syn_flood.detect(df, threshold=100, time_window_seconds=10)
        assert len(alerts) > 0
        assert alerts.iloc[0]["rule_id"] == "rule-001-syn-flood"

    def test_no_alert_below_threshold(self):
        base = pd.Timestamp("2024-01-01 00:00:00")
        records = [
            {"timestamp": base + pd.Timedelta(seconds=i),
             "src_ip": "10.0.0.50", "dst_ip": "10.0.0.100",
             "tcp_flags": "S", "protocol": "TCP",
             "src_port": 1000 + i, "dst_port": 80,
             "packet_length": 60, "dns_query": None,
             "arp_op": None, "arp_src_mac": None, "arp_src_ip": None, "arp_dst_ip": None}
            for i in range(5)
        ]
        df = _make_df(records)
        alerts = syn_flood.detect(df, threshold=100, time_window_seconds=10)
        assert len(alerts) == 0


class TestPortScan:
    def test_detects_scan(self):
        base = pd.Timestamp("2024-01-01 00:00:00")
        records = [
            {"timestamp": base + pd.Timedelta(milliseconds=i * 50),
             "src_ip": "10.0.0.50", "dst_ip": "10.0.0.100",
             "tcp_flags": "S", "protocol": "TCP",
             "src_port": 5000, "dst_port": i + 1,
             "packet_length": 60, "dns_query": None,
             "arp_op": None, "arp_src_mac": None, "arp_src_ip": None, "arp_dst_ip": None}
            for i in range(50)
        ]
        df = _make_df(records)
        alerts = port_scan.detect(df, unique_ports_threshold=20, time_window_seconds=60)
        assert len(alerts) > 0
        assert alerts.iloc[0]["mitre_technique_id"] == "T1046"


class TestArpSpoof:
    def test_detects_spoof(self):
        records = [
            {"timestamp": "2024-01-01 00:00:00", "protocol": "ARP", "arp_op": 2,
             "arp_src_mac": "aa:bb:cc:dd:ee:01", "arp_src_ip": "10.0.0.1",
             "src_ip": None, "dst_ip": None, "src_port": None, "dst_port": None,
             "tcp_flags": None, "dns_query": None, "packet_length": 42, "arp_dst_ip": "10.0.0.100"},
            {"timestamp": "2024-01-01 00:00:01", "protocol": "ARP", "arp_op": 2,
             "arp_src_mac": "aa:bb:cc:dd:ee:99", "arp_src_ip": "10.0.0.1",
             "src_ip": None, "dst_ip": None, "src_port": None, "dst_port": None,
             "tcp_flags": None, "dns_query": None, "packet_length": 42, "arp_dst_ip": "10.0.0.100"},
        ]
        df = _make_df(records)
        alerts = arp_spoof.detect(df, max_macs_per_ip=1)
        assert len(alerts) == 1
        assert "T1557.002" in alerts.iloc[0]["mitre_technique_id"]

    def test_no_alert_single_mac(self):
        records = [
            {"timestamp": "2024-01-01 00:00:00", "protocol": "ARP", "arp_op": 2,
             "arp_src_mac": "aa:bb:cc:dd:ee:01", "arp_src_ip": "10.0.0.1",
             "src_ip": None, "dst_ip": None, "src_port": None, "dst_port": None,
             "tcp_flags": None, "dns_query": None, "packet_length": 42, "arp_dst_ip": "10.0.0.100"},
            {"timestamp": "2024-01-01 00:00:01", "protocol": "ARP", "arp_op": 2,
             "arp_src_mac": "aa:bb:cc:dd:ee:01", "arp_src_ip": "10.0.0.1",
             "src_ip": None, "dst_ip": None, "src_port": None, "dst_port": None,
             "tcp_flags": None, "dns_query": None, "packet_length": 42, "arp_dst_ip": "10.0.0.100"},
        ]
        df = _make_df(records)
        alerts = arp_spoof.detect(df, max_macs_per_ip=1)
        assert len(alerts) == 0


class TestDnsExfiltration:
    def test_detects_high_entropy(self):
        records = [
            {"timestamp": "2024-01-01 00:00:00", "protocol": "DNS",
             "dns_query": "a8f3k2m9x7b4c1d6e5g0h.j8k2l3m4n5o6p7q8r9s0.exfil.evil.com",
             "src_ip": "10.0.0.50", "dst_ip": "10.0.0.1",
             "src_port": 12345, "dst_port": 53, "tcp_flags": None,
             "packet_length": 100, "arp_op": None, "arp_src_mac": None,
             "arp_src_ip": None, "arp_dst_ip": None},
        ]
        df = _make_df(records)
        alerts = dns_exfiltration.detect(df, max_subdomain_length=50, entropy_threshold=3.0)
        assert len(alerts) > 0

    def test_normal_dns_no_alert(self):
        records = [
            {"timestamp": "2024-01-01 00:00:00", "protocol": "DNS",
             "dns_query": "www.google.com",
             "src_ip": "10.0.0.10", "dst_ip": "10.0.0.1",
             "src_port": 12345, "dst_port": 53, "tcp_flags": None,
             "packet_length": 60, "arp_op": None, "arp_src_mac": None,
             "arp_src_ip": None, "arp_dst_ip": None},
        ]
        df = _make_df(records)
        alerts = dns_exfiltration.detect(df, max_subdomain_length=50, entropy_threshold=3.5)
        assert len(alerts) == 0


class TestBeaconing:
    def test_detects_regular_intervals(self):
        base = pd.Timestamp("2024-01-01 00:00:00")
        records = [
            {"timestamp": base + pd.Timedelta(seconds=i * 30),
             "protocol": "DNS", "dns_query": "c2.malware.com",
             "src_ip": "10.0.0.50", "dst_ip": "10.0.0.1",
             "src_port": 12345, "dst_port": 53, "tcp_flags": None,
             "packet_length": 80, "arp_op": None, "arp_src_mac": None,
             "arp_src_ip": None, "arp_dst_ip": None}
            for i in range(20)
        ]
        df = _make_df(records)
        alerts = beaconing.detect(df, min_queries=10, cv_threshold=0.2)
        assert len(alerts) > 0
        assert alerts.iloc[0]["mitre_technique_id"] == "T1071.004"

    def test_no_alert_irregular(self):
        base = pd.Timestamp("2024-01-01 00:00:00")
        intervals = [1, 45, 3, 120, 7, 200, 2, 50, 15, 80, 5, 150]
        cumulative = [sum(intervals[:i+1]) for i in range(len(intervals))]
        records = [
            {"timestamp": base + pd.Timedelta(seconds=t),
             "protocol": "DNS", "dns_query": "random.com",
             "src_ip": "10.0.0.10", "dst_ip": "10.0.0.1",
             "src_port": 12345, "dst_port": 53, "tcp_flags": None,
             "packet_length": 80, "arp_op": None, "arp_src_mac": None,
             "arp_src_ip": None, "arp_dst_ip": None}
            for t in cumulative
        ]
        df = _make_df(records)
        alerts = beaconing.detect(df, min_queries=10, cv_threshold=0.2)
        assert len(alerts) == 0
