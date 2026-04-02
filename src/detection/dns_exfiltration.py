import math
from collections import Counter
import pandas as pd


def calc_entropy(text):
    
    if not text:
        return 0.0
    freq = Counter(text)
    length = len(text)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def get_subdomain(domain):
   
    parts = domain.rstrip(".").split(".")
    if len(parts) > 2:
        return ".".join(parts[:-2])
    return ""


def detect(df, max_subdomain_length=50, entropy_threshold=3.5):

    dns_packets = df[df["protocol"] == "DNS"].copy()
    if dns_packets.empty:
        return _empty_alerts()

    dns_packets = dns_packets.dropna(subset=["dns_query"])
    alerts = []

    for _, row in dns_packets.iterrows():
        query = row["dns_query"]
        subdomain = get_subdomain(query)

        if not subdomain:
            continue

        entropy = calc_entropy(subdomain)
        length = len(subdomain)

        # flag if subdomain is too long OR too random
        if length > max_subdomain_length or entropy > entropy_threshold:
            alerts.append({
                "timestamp": row["timestamp"],
                "rule_id": "rule-004-dns-exfil",
                "rule_title": "DNS Exfiltration Suspected",
                "severity": "high",
                "src_ip": row["src_ip"],
                "dst_ip": row["dst_ip"],
                "details": f"Query: {query} (subdomain len={length}, entropy={entropy:.2f})",
                "mitre_technique_id": "T1048.003",
            })

    if not alerts:
        return _empty_alerts()
    return pd.DataFrame(alerts)


def _empty_alerts():
    return pd.DataFrame(columns=[
        "timestamp", "rule_id", "rule_title", "severity",
        "src_ip", "dst_ip", "details", "mitre_technique_id"
    ])
