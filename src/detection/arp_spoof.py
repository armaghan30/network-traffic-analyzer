import pandas as pd


def detect(df, max_macs_per_ip=1):

    # filter to ARP replies only (op=2 means reply)
    arp_replies = df[(df["protocol"] == "ARP") & (df["arp_op"] == 2)].copy()
    if arp_replies.empty:
        return _empty_alerts()

    alerts = []

    # for each IP, check how many different MACs claimed it
    for src_ip, group in arp_replies.groupby("arp_src_ip"):
        unique_macs = group["arp_src_mac"].unique()

        if len(unique_macs) > max_macs_per_ip:
            alerts.append({
                "timestamp": group["timestamp"].iloc[0],
                "rule_id": "rule-003-arp-spoof",
                "rule_title": "ARP Spoofing Detected",
                "severity": "critical",
                "src_ip": src_ip,
                "dst_ip": "broadcast",
                "details": f"IP {src_ip} claimed by {len(unique_macs)} different MACs: {', '.join(unique_macs)}",
                "mitre_technique_id": "T1557.002",
            })

    if not alerts:
        return _empty_alerts()
    return pd.DataFrame(alerts)


def _empty_alerts():
    return pd.DataFrame(columns=[
        "timestamp", "rule_id", "rule_title", "severity",
        "src_ip", "dst_ip", "details", "mitre_technique_id"
    ])
