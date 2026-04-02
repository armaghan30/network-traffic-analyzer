# Network Traffic Analyzer & Intrusion Detection Dashboard

A Python-based network traffic analysis tool that ingests PCAP files, detects common attack patterns, maps findings to the MITRE ATT&CK framework, and displays results on an interactive Streamlit dashboard.

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-red)
![License](https://img.shields.io/badge/License-MIT-green)

## Features

### Detection Capabilities
| Attack Pattern | Detection Method | MITRE ATT&CK |
|---|---|---|
| SYN Flood | High-rate SYN packet counting per source IP | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) - Network DoS |
| Port Scanning | Unique destination port counting per (src, dst) pair | [T1046](https://attack.mitre.org/techniques/T1046/) - Network Service Discovery |
| ARP Spoofing | Multiple MACs claiming the same IP via ARP replies | [T1557.002](https://attack.mitre.org/techniques/T1557/002/) - ARP Cache Poisoning |
| DNS Exfiltration | Shannon entropy and length analysis of DNS subdomains | [T1048.003](https://attack.mitre.org/techniques/T1048/003/) - Exfiltration via DNS |
| C2 Beaconing | Coefficient of variation analysis of DNS query intervals | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) - C2 over DNS |

### Dashboard
- **Traffic volume** over time (area chart)
- **Top talkers** by packet count (bar chart)
- **Protocol distribution** (donut chart)
- **Alert timeline** with severity color coding (scatter plot)
- **Port activity heatmap** for top destination ports
- **MITRE ATT&CK coverage** summary table
- **Filterable alert table** with full detection details
- **Export** alerts as JSON or CSV incident reports

### Architecture
```
PCAP File → Scapy Parser → Pandas DataFrame → Detection Engine → MITRE Mapper → Dashboard
                                                    ↑
                                              YAML Sigma Rules
```

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Generate Sample PCAP
The sample PCAP contains simulated attack traffic for demonstration:
```bash
python -m scripts.generate_pcap
```

This creates `data/sample.pcap` with:
- Normal HTTP/DNS background traffic (~200 packets)
- SYN flood burst (300 SYN packets in ~20 seconds)
- Sequential port scan (ports 1-1024)
- ARP spoofing (gateway IP claimed by two MACs)
- DNS exfiltration (high-entropy long subdomain queries)
- C2 beaconing (periodic DNS queries every ~30 seconds)

### 3. Launch the Dashboard
```bash
streamlit run app.py
```

### 4. Analyze Traffic
- Select **"Use Sample PCAP"** in the sidebar, or upload your own `.pcap` file
- Browse the **Overview** tab for traffic statistics
- Check the **Alerts** tab for detected threats with MITRE ATT&CK mapping
- Use **Protocol Analysis** for deep-dive into port activity
- **Export** alerts as JSON/CSV from the Export tab

## Project Structure
```
├── app.py                          # Streamlit dashboard entry point
├── config/
│   └── settings.yaml               # Detection thresholds and settings
├── rules/                          # Sigma-like YAML detection rules
│   ├── syn_flood.yaml
│   ├── port_scan.yaml
│   ├── arp_spoof.yaml
│   ├── dns_exfiltration.yaml
│   └── beaconing.yaml
├── src/
│   ├── ingest/
│   │   └── pcap_loader.py          # PCAP file loading (Scapy)
│   ├── enrichment/
│   │   └── packet_to_dataframe.py  # Packet → DataFrame conversion
│   ├── detection/
│   │   ├── rule_engine.py          # Orchestrates all detectors
│   │   ├── syn_flood.py            # SYN flood detection
│   │   ├── port_scan.py            # Port scan detection
│   │   ├── arp_spoof.py            # ARP spoofing detection
│   │   ├── dns_exfiltration.py     # DNS exfil via entropy analysis
│   │   └── beaconing.py            # C2 beaconing via interval analysis
│   ├── mitre/
│   │   └── attack_mapper.py        # MITRE ATT&CK enrichment
│   ├── export/
│   │   └── alert_exporter.py       # JSON/CSV export
│   └── dashboard/
│       ├── layout.py               # Tab layout and rendering
│       ├── charts.py               # Plotly chart factories
│       └── filters.py              # Sidebar filter widgets
├── scripts/
│   └── generate_pcap.py            # Sample PCAP generator
├── tests/
│   ├── test_packet_to_dataframe.py
│   ├── test_detections.py
│   └── test_alert_exporter.py
├── requirements.txt
└── README.md
```

## Detection Rules (Sigma Format)

Detection rules are defined in YAML files under `rules/`. Each rule follows a Sigma-inspired format:

```yaml
title: SYN Flood Detection
id: rule-001-syn-flood
severity: high
mitre:
  technique_id: "T1498.001"
  technique_name: "Network Denial of Service: Direct Network Flood"
  tactic: "Impact"
detection:
  selection:
    tcp_flags: "S"
  aggregation:
    group_by: src_ip
    function: count
    threshold: 100
    time_window_seconds: 10
```

Thresholds can be tuned in `config/settings.yaml` without modifying code.

## Running Tests
```bash
pytest tests/ -v
```

## Using Your Own PCAP Files

You can analyze any PCAP file from:
- **Wireshark** captures from your own lab (e.g., Metasploitable2)
- **Public datasets** like [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) or [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset)
- **CTF challenges** involving network forensics

Upload via the dashboard sidebar or place files in the `data/` directory.

## Tech Stack
- **Scapy** - Packet parsing and PCAP ingestion
- **Pandas** - Data transformation and analysis
- **Streamlit** - Interactive web dashboard
- **Plotly** - Interactive charts and visualizations
- **PyYAML** - Sigma-like detection rule parsing
- **NumPy** - Statistical calculations (beaconing CV analysis)

## License
MIT
