import pandas as pd


def detect(df, threshold=100, time_window_seconds=10):

    # only look at packets with SYN flag
    syn_packets = df[df["tcp_flags"] == "S"].copy()
    if syn_packets.empty:
        return _empty_alerts()

    syn_packets = syn_packets.set_index("timestamp").sort_index()
    alerts = []

    # check each source IP separately
    for src_ip, group in syn_packets.groupby("src_ip"):
        # count packets in each time window
        window = f"{time_window_seconds}s"
        counts = group.resample(window).size()

        for window_time, count in counts.items():
            if count >= threshold:
                # find which IPs were targeted
                window_end = window_time + pd.Timedelta(seconds=time_window_seconds)
                targets = group.loc[window_time:window_end, "dst_ip"].unique()

                alerts.append({
                    "timestamp": window_time,
                    "rule_id": "rule-001-syn-flood",
                    "rule_title": "SYN Flood Detected",
                    "severity": "high",
                    "src_ip": src_ip,
                    "dst_ip": ", ".join(str(ip) for ip in targets[:5]),
                    "details": f"{count} SYN packets in {time_window_seconds}s window",
                    "mitre_technique_id": "T1498.001",
                })

    if not alerts:
        return _empty_alerts()
    return pd.DataFrame(alerts)


def _empty_alerts():
    return pd.DataFrame(columns=[
        "timestamp", "rule_id", "rule_title", "severity",
        "src_ip", "dst_ip", "details", "mitre_technique_id"
    ])
