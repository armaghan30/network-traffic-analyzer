
import streamlit as st
import pandas as pd

from src.dashboard import charts
from src.export.alert_exporter import to_json, to_csv


def render_metrics(df, alerts_df):
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Packets", f"{len(df):,}")
    col2.metric("Unique Source IPs", df["src_ip"].nunique() if not df.empty else 0)
    col3.metric("Protocols", df["protocol"].nunique() if not df.empty else 0)

    critical = len(alerts_df[alerts_df["severity"] == "critical"]) if not alerts_df.empty else 0
    col4.metric("Critical Alerts", critical)


def render_tabs(df, alerts_df):
    tab1, tab2, tab3, tab4 = st.tabs(["Overview", "Alerts", "Protocol Analysis", "Export"])

    # === Overview Tab ===
    with tab1:
        if df.empty:
            st.info("No packet data to display. Upload a PCAP file to get started.")
            return

        st.plotly_chart(charts.fig_traffic_volume(df), use_container_width=True)

        col1, col2 = st.columns(2)
        with col1:
            st.plotly_chart(charts.fig_top_talkers(df), use_container_width=True)
        with col2:
            st.plotly_chart(charts.fig_protocol_distribution(df), use_container_width=True)

    # === Alerts Tab ===
    with tab2:
        if alerts_df.empty:
            st.success("No alerts detected - traffic looks clean!")
        else:
            st.plotly_chart(charts.fig_alert_timeline(alerts_df), use_container_width=True)

            # show alerts in a table
            st.subheader(f"Alert Details ({len(alerts_df)} total)")
            cols_to_show = [
                "timestamp", "severity", "rule_title", "src_ip", "dst_ip",
                "details", "mitre_technique_id", "mitre_technique_name", "mitre_tactic"
            ]
            # only show columns that actually exist
            cols_to_show = [c for c in cols_to_show if c in alerts_df.columns]
            st.dataframe(alerts_df[cols_to_show], use_container_width=True, hide_index=True)

            # MITRE ATT&CK summary
            if "mitre_technique_id" in alerts_df.columns:
                st.subheader("MITRE ATT&CK Coverage")
                summary = (
                    alerts_df.groupby(["mitre_technique_id", "mitre_technique_name", "mitre_tactic"])
                    .size()
                    .reset_index(name="alert_count")
                )
                st.dataframe(summary, use_container_width=True, hide_index=True)

    # === Protocol Analysis Tab ===
    with tab3:
        if df.empty:
            st.info("No data to display.")
        else:
            st.plotly_chart(charts.fig_port_heatmap(df), use_container_width=True)

            st.subheader("Protocol Breakdown")
            proto_stats = df.groupby("protocol").agg(
                packets=("protocol", "size"),
                unique_src_ips=("src_ip", "nunique"),
                avg_packet_size=("packet_length", "mean"),
            ).sort_values("packets", ascending=False)
            st.dataframe(proto_stats, use_container_width=True)

    # === Export Tab ===
    with tab4:
        st.subheader("Export Incident Report")

        if alerts_df.empty:
            st.info("No alerts to export.")
        else:
            col1, col2 = st.columns(2)
            with col1:
                st.download_button(
                    "Download JSON Report",
                    data=to_json(alerts_df),
                    file_name="incident_report.json",
                    mime="application/json",
                )
            with col2:
                st.download_button(
                    "Download CSV Report",
                    data=to_csv(alerts_df),
                    file_name="incident_report.csv",
                    mime="text/csv",
                )

            st.subheader("Report Preview")
            st.json(to_json(alerts_df))
