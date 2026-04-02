
import numpy as np
import pandas as pd


def detect(df, min_queries=10, cv_threshold=0.2, min_interval_seconds=1.0):

    dns_packets = df[df["protocol"] == "DNS"].dropna(subset=["dns_query"]).copy()
    if dns_packets.empty:
        return _empty_alerts()

    dns_packets = dns_packets.sort_values("timestamp")
    alerts = []

    # group by (source IP, domain) to find repeated queries
    for (src_ip, domain), group in dns_packets.groupby(["src_ip", "dns_query"]):
        if len(group) < min_queries:
            continue

        # calculate time between consecutive queries
        timestamps = group["timestamp"].values
        deltas = np.diff(timestamps.astype("int64")) / 1e9  # convert nanosecs to secs

        if len(deltas) == 0:
            continue

        mean_interval = np.mean(deltas)
        std_interval = np.std(deltas)

        # skip if intervals are too short (probably just burst traffic)
        if mean_interval < min_interval_seconds:
            continue

        # coefficient of variation - lower = more regular
        cv = std_interval / mean_interval if mean_interval > 0 else float("inf")

        if cv < cv_threshold:
            alerts.append({
                "timestamp": group["timestamp"].iloc[0],
                "rule_id": "rule-005-beaconing",
                "rule_title": "C2 Beaconing Detected",
                "severity": "critical",
                "src_ip": src_ip,
                "dst_ip": domain,
                "details": f"Domain: {domain} | {len(group)} queries, avg interval={mean_interval:.1f}s, CV={cv:.3f}",
                "mitre_technique_id": "T1071.004",
            })

    if not alerts:
        return _empty_alerts()
    return pd.DataFrame(alerts)


def _empty_alerts():
    return pd.DataFrame(columns=[
        "timestamp", "rule_id", "rule_title", "severity",
        "src_ip", "dst_ip", "details", "mitre_technique_id"
    ])
