# Network Traffic Analyzer

A beginner-level network security project: load a **PCAP file**, turn the packets into a table, run **simple threshold-based detection rules** for common attack patterns, and explore the results in a **Streamlit dashboard**. Each alert is labelled with the matching MITRE ATT&CK technique and can be exported as JSON or CSV.

It is a learning tool for packet analysis and basic detection logic, not a production intrusion detection system: it analyses saved captures offline and uses fixed thresholds.

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-red)
![License](https://img.shields.io/badge/License-MIT-green)

## Features

### Detection rules
| Attack pattern | How it is detected | MITRE ATT&CK |
|---|---|---|
| SYN flood | Counts SYN packets per source IP within a time window | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) Network DoS: Direct Network Flood |
| Port scan | Counts unique destination ports per (source, destination) pair within a time window | [T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery |
| ARP spoofing | Flags an IP address claimed by more than one MAC in ARP replies | [T1557.002](https://attack.mitre.org/techniques/T1557/002/) ARP Cache Poisoning |
| DNS exfiltration | Flags long or high-entropy (Shannon entropy) DNS subdomains | [T1048.003](https://attack.mitre.org/techniques/T1048/003/) Exfiltration Over Unencrypted Non-C2 Protocol |
| C2 beaconing | Flags DNS queries repeated at very regular intervals (low coefficient of variation) | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) Application Layer Protocol: DNS |

Thresholds (packet counts, time windows, entropy limits) are configurable in `config/settings.yaml` without changing code.

### Dashboard (Streamlit + Plotly)
- Traffic volume over time, top talkers and protocol distribution
- Alert timeline coloured by severity
- Port activity heatmap for the most-used destination ports
- MITRE ATT&CK summary of the triggered techniques
- Filterable alert table
- Export of alerts as JSON or CSV

### Architecture
```
PCAP file → Scapy parser → pandas DataFrame → detection functions → MITRE label lookup → Streamlit dashboard
                                                   ↑
                                     thresholds from config/settings.yaml
```

## Quick start

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Generate the sample PCAP
The project includes a generator for a synthetic capture containing normal traffic plus each attack pattern:
```bash
python -m scripts.generate_pcap
```

This creates `data/sample.pcap` with:
- Normal HTTP/DNS background traffic (~200 packets)
- A SYN flood burst (300 SYN packets in ~20 seconds)
- A sequential port scan (ports 1–1024)
- ARP spoofing (gateway IP claimed by two MACs)
- DNS exfiltration (long, high-entropy subdomain queries)
- C2 beaconing (DNS queries roughly every 30 seconds)

### 3. Launch the dashboard
```bash
streamlit run app.py
```

### 4. Analyse traffic
- Choose **"Use Sample PCAP"** in the sidebar or upload your own `.pcap` file
- **Overview** tab: traffic statistics
- **Alerts** tab: detections with their MITRE ATT&CK technique
- **Protocol Analysis** tab: port activity
- **Export** tab: download alerts as JSON or CSV

## Project structure
```
├── app.py                          # Streamlit dashboard entry point
├── config/
│   └── settings.yaml               # Detection thresholds and settings
├── rules/                          # Sigma-style YAML descriptions of each detection (documentation)
├── src/
│   ├── ingest/pcap_loader.py       # PCAP loading (Scapy)
│   ├── enrichment/packet_to_dataframe.py  # Packet → DataFrame conversion
│   ├── detection/                  # One module per detection + rule_engine.py that runs them all
│   ├── mitre/attack_mapper.py      # Adds MITRE ATT&CK technique details to alerts
│   ├── export/alert_exporter.py    # JSON/CSV export
│   └── dashboard/                  # Layout, charts and filters
├── scripts/generate_pcap.py        # Synthetic sample PCAP generator
└── tests/                          # pytest suite (19 tests)
```

**About `rules/`:** each YAML file describes one detection in a Sigma-inspired format (title, severity, MITRE technique, logic). These files are documentation. The detection logic itself is implemented in Python under `src/detection/` and reads its thresholds from `config/settings.yaml`.

## Running tests
```bash
pytest tests/ -v
```

## Using your own PCAP files
- Wireshark captures from your own lab (for example, a Metasploitable2 VM)
- Public datasets such as [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) or [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset)
- Network-forensics CTF challenges

Upload them through the dashboard sidebar.

## Tech stack
- **Scapy**: packet parsing and PCAP ingestion
- **pandas** / **NumPy**: data processing and statistics
- **Streamlit** / **Plotly**: dashboard and interactive charts
- **PyYAML**: configuration
- **pytest**: tests

## Limitations and future work
- **Offline only:** analyses saved PCAP files and loads them fully into memory. It does not monitor live traffic.
- **Simple fixed thresholds:** the rules are easy to evade and can raise false positives on busy networks. Thresholds need tuning for real traffic.
- **Validated on synthetic data:** detections have been tested against the generated sample capture, not benchmarked on large public datasets.
- **Limited protocol coverage:** focuses on TCP SYN, ARP and DNS patterns.
- **Future work:** load detections directly from the YAML rules, evaluate precision and recall on CICIDS2017, add live capture, and add flow-based or ML-based anomaly detection.

## Ethical use
Only capture and analyse network traffic that you own or are explicitly authorized to monitor. Capturing other people's traffic without permission may be illegal.

## License
[MIT](LICENSE)
