
import pytest
import pandas as pd
from scapy.all import IP, TCP, UDP, DNS, DNSQR, ARP, Ether

from src.enrichment.packet_to_dataframe import packets_to_dataframe


def _make_tcp_syn(src="10.0.0.1", dst="10.0.0.2", dport=80):
    pkt = IP(src=src, dst=dst) / TCP(sport=12345, dport=dport, flags="S")
    pkt.time = 1700000000.0
    return pkt


def _make_dns_query(src="10.0.0.1", domain="example.com"):
    pkt = IP(src=src, dst="8.8.8.8") / UDP(sport=12345, dport=53) / DNS(rd=1, qd=DNSQR(qname=domain))
    pkt.time = 1700000001.0
    return pkt


def _make_arp_reply(src_mac="aa:bb:cc:dd:ee:01", src_ip="10.0.0.1"):
    pkt = Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, hwsrc=src_mac, psrc=src_ip)
    pkt.time = 1700000002.0
    return pkt


class TestPacketsToDataframe:
    def test_empty_input(self):
        df = packets_to_dataframe([])
        assert isinstance(df, pd.DataFrame)
        assert len(df) == 0
        assert "timestamp" in df.columns

    def test_tcp_packet(self):
        df = packets_to_dataframe([_make_tcp_syn()])
        assert len(df) == 1
        assert df.iloc[0]["protocol"] == "TCP"
        assert df.iloc[0]["src_ip"] == "10.0.0.1"
        assert df.iloc[0]["dst_port"] == 80
        assert df.iloc[0]["tcp_flags"] == "S"

    def test_dns_packet(self):
        df = packets_to_dataframe([_make_dns_query(domain="test.com")])
        assert len(df) == 1
        assert df.iloc[0]["protocol"] == "DNS"
        assert "test.com" in str(df.iloc[0]["dns_query"])

    def test_arp_packet(self):
        df = packets_to_dataframe([_make_arp_reply()])
        assert len(df) == 1
        assert df.iloc[0]["protocol"] == "ARP"
        assert df.iloc[0]["arp_op"] == 2

    def test_mixed_packets(self):
        packets = [_make_tcp_syn(), _make_dns_query(), _make_arp_reply()]
        df = packets_to_dataframe(packets)
        assert len(df) == 3
        protocols = set(df["protocol"].values)
        assert "TCP" in protocols
        assert "DNS" in protocols
        assert "ARP" in protocols

    def test_timestamp_is_datetime(self):
        df = packets_to_dataframe([_make_tcp_syn()])
        assert pd.api.types.is_datetime64_any_dtype(df["timestamp"])
