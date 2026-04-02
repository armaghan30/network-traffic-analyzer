

import pandas as pd

# mapping of technique IDs to their full details
MITRE_TECHNIQUES = {
    "T1498.001": {
        "id": "T1498.001",
        "name": "Network Denial of Service: Direct Network Flood",
        "tactic": "Impact",
        "url": "https://attack.mitre.org/techniques/T1498/001/",
    },
    "T1046": {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "T1557.002": {
        "id": "T1557.002",
        "name": "Adversary-in-the-Middle: ARP Cache Poisoning",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1557/002/",
    },
    "T1048.003": {
        "id": "T1048.003",
        "name": "Exfiltration Over Unencrypted Non-C2 Protocol",
        "tactic": "Exfiltration",
        "url": "https://attack.mitre.org/techniques/T1048/003/",
    },
    "T1071.004": {
        "id": "T1071.004",
        "name": "Application Layer Protocol: DNS",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1071/004/",
    },
}


def enrich_alerts(alerts_df):
    """Add MITRE ATT&CK technique name, tactic, and URL to each alert."""
    if alerts_df.empty:
        alerts_df["mitre_technique_name"] = []
        alerts_df["mitre_tactic"] = []
        alerts_df["mitre_url"] = []
        return alerts_df

    # look up each technique ID and add the extra columns
    names = []
    tactics = []
    urls = []

    for tid in alerts_df["mitre_technique_id"]:
        technique = MITRE_TECHNIQUES.get(tid, {})
        names.append(technique.get("name", "Unknown"))
        tactics.append(technique.get("tactic", "Unknown"))
        urls.append(technique.get("url", ""))

    alerts_df["mitre_technique_name"] = names
    alerts_df["mitre_tactic"] = tactics
    alerts_df["mitre_url"] = urls

    return alerts_df
