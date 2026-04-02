
import pandas as pd
from scapy.all import IP, TCP, UDP, ICMP, ARP, DNS, DNSQR
from datetime import datetime


def extract_fields(pkt):
    """Pull out the important fields from a single packet."""

    # start with default values
    info = {
        "timestamp": datetime.fromtimestamp(float(pkt.time)),
        "src_ip": None,
        "dst_ip": None,
        "src_port": None,
        "dst_port": None,
        "protocol": "OTHER",
        "packet_length": len(pkt),
        "tcp_flags": None,
        "dns_query": None,
        "arp_op": None,
        "arp_src_mac": None,
        "arp_src_ip": None,
        "arp_dst_ip": None,
    }

    # check if packet has IP layer
    if pkt.haslayer(IP):
        info["src_ip"] = pkt[IP].src
        info["dst_ip"] = pkt[IP].dst

        if pkt.haslayer(TCP):
            info["protocol"] = "TCP"
            info["src_port"] = pkt[TCP].sport
            info["dst_port"] = pkt[TCP].dport
            info["tcp_flags"] = str(pkt[TCP].flags)

        elif pkt.haslayer(UDP):
            info["protocol"] = "UDP"
            info["src_port"] = pkt[UDP].sport
            info["dst_port"] = pkt[UDP].dport

        elif pkt.haslayer(ICMP):
            info["protocol"] = "ICMP"

    # check for ARP
    if pkt.haslayer(ARP):
        info["protocol"] = "ARP"
        info["arp_op"] = pkt[ARP].op  # 1=request, 2=reply
        info["arp_src_mac"] = pkt[ARP].hwsrc
        info["arp_src_ip"] = pkt[ARP].psrc
        info["arp_dst_ip"] = pkt[ARP].pdst

    # check for DNS
    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
        info["protocol"] = "DNS"
        try:
            qname = pkt[DNSQR].qname
            if isinstance(qname, bytes):
                qname = qname.decode("utf-8", errors="ignore")
            info["dns_query"] = qname.rstrip(".")
        except:
            pass  # sometimes DNS parsing fails, just skip it

    return info


def packets_to_dataframe(packets):
    
    if len(packets) == 0:
        # return empty dataframe with the right columns
        return pd.DataFrame(columns=[
            "timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
            "protocol", "packet_length", "tcp_flags", "dns_query",
            "arp_op", "arp_src_mac", "arp_src_ip", "arp_dst_ip"
        ])

    # extract fields from each packet into a list of dicts
    rows = []
    for pkt in packets:
        rows.append(extract_fields(pkt))

    df = pd.DataFrame(rows)

    # convert types
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["src_port"] = df["src_port"].astype("Int64")  # nullable int
    df["dst_port"] = df["dst_port"].astype("Int64")

    return df
