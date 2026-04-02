

import streamlit as st
import pandas as pd


def apply_filters(df, alerts_df):
    st.sidebar.markdown("---")
    st.sidebar.subheader("Filters")

    # time range slider
    if not df.empty:
        min_time = df["timestamp"].min().to_pydatetime()
        max_time = df["timestamp"].max().to_pydatetime()

        time_range = st.sidebar.slider(
            "Time Range",
            min_value=min_time,
            max_value=max_time,
            value=(min_time, max_time),
            format="HH:mm:ss",
        )

        # filter both dataframes by time
        df = df[(df["timestamp"] >= time_range[0]) & (df["timestamp"] <= time_range[1])]
        if not alerts_df.empty:
            alerts_df = alerts_df[
                (alerts_df["timestamp"] >= time_range[0]) &
                (alerts_df["timestamp"] <= time_range[1])
            ]

    # protocol filter
    if not df.empty:
        protocols = sorted(df["protocol"].unique())
        selected = st.sidebar.multiselect("Protocols", protocols, default=protocols)
        if selected:
            df = df[df["protocol"].isin(selected)]

    # source IP filter (only show if there aren't too many)
    if not df.empty:
        src_ips = sorted(df["src_ip"].dropna().unique())
        if len(src_ips) <= 50:
            selected_ips = st.sidebar.multiselect("Source IPs", src_ips, default=src_ips)
            if selected_ips:
                df = df[df["src_ip"].isin(selected_ips)]

    # severity filter for alerts
    if not alerts_df.empty:
        severities = sorted(alerts_df["severity"].unique())
        selected_sev = st.sidebar.multiselect("Alert Severity", severities, default=severities)
        if selected_sev:
            alerts_df = alerts_df[alerts_df["severity"].isin(selected_sev)]

    return df, alerts_df
