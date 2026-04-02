
import pandas as pd


def detect(df, unique_ports_threshold=20, time_window_seconds=60):

    # port scans usually use SYN packets
    syn_packets = df[df["tcp_flags"].isin(["S"])].copy()
    if syn_packets.empty:
        return _empty_alerts()

    syn_packets = syn_packets.set_index("timestamp").sort_index()
    alerts = []

    # group by source -> destination pair
    for (src_ip, dst_ip), group in syn_packets.groupby(["src_ip", "dst_ip"]):
        # slide through time windows
        start = group.index.min()
        end = group.index.max()
        current = start

        while current <= end:
            window_end = current + pd.Timedelta(seconds=time_window_seconds)
            window_data = group[current:window_end]
            unique_ports = window_data["dst_port"].nunique()

            if unique_ports >= unique_ports_threshold:
                # grab a sample of ports for the alert details
                sample_ports = sorted(window_data["dst_port"].dropna().unique()[:10])
                alerts.append({
                    "timestamp": current,
                    "rule_id": "rule-002-port-scan",
                    "rule_title": "Port Scan Detected",
                    "severity": "high",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "details": f"{unique_ports} unique ports in {time_window_seconds}s (sample: {sample_ports})",
                    "mitre_technique_id": "T1046",
                })
                # jump ahead so we dont alert on the same scan twice
                current = window_end
            else:
                current += pd.Timedelta(seconds=time_window_seconds // 2 or 1)

    if not alerts:
        return _empty_alerts()
    return pd.DataFrame(alerts)


def _empty_alerts():
    return pd.DataFrame(columns=[
        "timestamp", "rule_id", "rule_title", "severity",
        "src_ip", "dst_ip", "details", "mitre_technique_id"
    ])
