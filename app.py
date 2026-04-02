"""
Network Traffic Analyzer & Intrusion Detection Dashboard
Main Streamlit app

Run with: streamlit run app.py
"""

import os
import streamlit as st

from src.ingest.pcap_loader import load_pcap, load_pcap_from_bytes
from src.enrichment.packet_to_dataframe import packets_to_dataframe
from src.detection.rule_engine import run_detections
from src.mitre.attack_mapper import enrich_alerts
from src.dashboard.layout import render_metrics, render_tabs
from src.dashboard.filters import apply_filters

# page setup
st.set_page_config(
    page_title="Network Traffic Analyzer",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.title("Network Traffic Analyzer & Intrusion Detection")
st.caption("Upload a PCAP file to analyze network traffic and detect threats with MITRE ATT&CK mapping")

# --- Sidebar ---
st.sidebar.header("Data Source")
SAMPLE_PATH = "data/sample.pcap"

mode = st.sidebar.radio("Input Method", ["Upload PCAP", "Use Sample PCAP"])

pcap_data = None

if mode == "Upload PCAP":
    uploaded = st.sidebar.file_uploader(
        "Choose a PCAP file",
        type=["pcap", "pcapng", "cap"],
    )
    if uploaded is not None:
        pcap_data = uploaded.getvalue()

elif mode == "Use Sample PCAP":
    if os.path.exists(SAMPLE_PATH):
        st.sidebar.success(f"Using: {SAMPLE_PATH}")
        pcap_data = "sample"
    else:
        st.sidebar.warning(
            "Sample PCAP not found! Generate it first:\n\n"
            "```\npython -m scripts.generate_pcap\n```"
        )

# --- Main Processing ---
if pcap_data is not None:
    # step 1: load packets
    with st.spinner("Loading packets..."):
        if pcap_data == "sample":
            packets = load_pcap(SAMPLE_PATH)
        else:
            packets = load_pcap_from_bytes(pcap_data)
        df = packets_to_dataframe(packets)

    # step 2: run detections
    with st.spinner("Running detection engine..."):
        alerts_df = run_detections(df)
        alerts_df = enrich_alerts(alerts_df)

    # save to session state so filters dont re-trigger parsing
    st.session_state["df"] = df
    st.session_state["alerts_df"] = alerts_df

# --- Dashboard ---
if "df" in st.session_state:
    df = st.session_state["df"]
    alerts_df = st.session_state["alerts_df"]

    # apply sidebar filters
    filtered_df, filtered_alerts = apply_filters(df, alerts_df)

    # render everything
    render_metrics(filtered_df, filtered_alerts)
    render_tabs(filtered_df, filtered_alerts)

else:
    # landing page when no data is loaded
    st.info("Upload a PCAP file or load the sample to begin analysis.")
    st.markdown("---")

    col1, col2, col3 = st.columns(3)
    with col1:
        st.markdown("### Detection Capabilities")
        st.markdown("""
        - SYN Flood Detection
        - Port Scan Detection
        - ARP Spoofing Detection
        - DNS Exfiltration Detection
        - C2 Beaconing Detection
        """)
    with col2:
        st.markdown("### MITRE ATT&CK Mapping")
        st.markdown("""
        - T1498.001 - Network DoS
        - T1046 - Network Discovery
        - T1557.002 - ARP Poisoning
        - T1048.003 - DNS Exfiltration
        - T1071.004 - C2 over DNS
        """)
    with col3:
        st.markdown("### Export Options")
        st.markdown("""
        - JSON Incident Report
        - CSV Alert Export
        - Interactive Charts
        - Filterable Alert Table
        """)
