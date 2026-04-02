import os
import yaml
import pandas as pd

from src.detection import syn_flood, port_scan, arp_spoof, dns_exfiltration, beaconing


def load_settings(config_path="config/settings.yaml"):
    if os.path.exists(config_path):
        with open(config_path, "r") as f:
            return yaml.safe_load(f) or {}
    return {}


def load_rules(rules_dir="rules"):
    rules = []
    if not os.path.isdir(rules_dir):
        return rules
    for fname in sorted(os.listdir(rules_dir)):
        if fname.endswith((".yaml", ".yml")):
            with open(os.path.join(rules_dir, fname), "r") as f:
                rule = yaml.safe_load(f)
                if rule:
                    rules.append(rule)
    return rules


def run_detections(df, config_path="config/settings.yaml"):
    settings = load_settings(config_path)
    det = settings.get("detection", {})

    all_alerts = []

    # 1. SYN Flood detection
    syn_cfg = det.get("syn_flood", {})
    alerts = syn_flood.detect(
        df,
        threshold=syn_cfg.get("threshold", 100),
        time_window_seconds=syn_cfg.get("time_window_seconds", 10),
    )
    all_alerts.append(alerts)

    # 2. Port Scan detection
    ps_cfg = det.get("port_scan", {})
    alerts = port_scan.detect(
        df,
        unique_ports_threshold=ps_cfg.get("unique_ports_threshold", 20),
        time_window_seconds=ps_cfg.get("time_window_seconds", 60),
    )
    all_alerts.append(alerts)

    # 3. ARP Spoofing detection
    arp_cfg = det.get("arp_spoof", {})
    alerts = arp_spoof.detect(
        df,
        max_macs_per_ip=arp_cfg.get("max_macs_per_ip", 1),
    )
    all_alerts.append(alerts)

    # 4. DNS Exfiltration detection
    dns_cfg = det.get("dns_exfiltration", {})
    alerts = dns_exfiltration.detect(
        df,
        max_subdomain_length=dns_cfg.get("max_subdomain_length", 50),
        entropy_threshold=dns_cfg.get("entropy_threshold", 3.5),
    )
    all_alerts.append(alerts)

    # 5. Beaconing detection
    bcn_cfg = det.get("beaconing", {})
    alerts = beaconing.detect(
        df,
        min_queries=bcn_cfg.get("min_queries", 10),
        cv_threshold=bcn_cfg.get("cv_threshold", 0.2),
        min_interval_seconds=bcn_cfg.get("min_interval_seconds", 1),
    )
    all_alerts.append(alerts)

    # combine all alerts into one dataframe
    combined = pd.concat(all_alerts, ignore_index=True)
    if not combined.empty:
        combined = combined.sort_values("timestamp").reset_index(drop=True)

    return combined
