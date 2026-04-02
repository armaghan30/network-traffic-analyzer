
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd


def fig_traffic_volume(df, resample="1s"):
    ts = df.set_index("timestamp").resample(resample).size().reset_index(name="packets")
    fig = px.area(
        ts, x="timestamp", y="packets",
        title="Traffic Volume Over Time",
        labels={"timestamp": "Time", "packets": "Packets"},
    )
    fig.update_layout(hovermode="x unified")
    return fig


def fig_top_talkers(df, n=10):
    top = df["src_ip"].value_counts().head(n).sort_values()
    fig = px.bar(
        x=top.values, y=top.index, orientation="h",
        title=f"Top {n} Source IPs (by packet count)",
        labels={"x": "Packets", "y": "Source IP"},
    )
    fig.update_layout(yaxis_type="category")
    return fig


def fig_protocol_distribution(df):
    counts = df["protocol"].value_counts().reset_index()
    counts.columns = ["protocol", "count"]
    fig = px.pie(
        counts, values="count", names="protocol",
        title="Protocol Distribution",
        hole=0.4,
    )
    return fig


def fig_alert_timeline(alerts_df):
    if alerts_df.empty:
        fig = go.Figure()
        fig.update_layout(title="Alert Timeline (No Alerts)")
        return fig

    # map severity to numbers for the y-axis
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    colors = {"critical": "#dc3545", "high": "#fd7e14", "medium": "#ffc107", "low": "#28a745"}

    plot_df = alerts_df.copy()
    plot_df["severity_num"] = plot_df["severity"].map(severity_order).fillna(1)

    fig = px.scatter(
        plot_df, x="timestamp", y="severity_num",
        color="severity",
        color_discrete_map=colors,
        hover_data=["rule_title", "src_ip", "dst_ip", "details"],
        title="Alert Timeline",
        labels={"timestamp": "Time", "severity_num": "Severity"},
    )
    fig.update_yaxes(
        tickvals=[1, 2, 3, 4],
        ticktext=["Low", "Medium", "High", "Critical"],
    )
    fig.update_traces(marker=dict(size=12))
    return fig


def fig_port_heatmap(df, top_n_ports=20):
    tcp_udp = df[df["dst_port"].notna()].copy()
    if tcp_udp.empty:
        fig = go.Figure()
        fig.update_layout(title="Port Activity Heatmap (No Data)")
        return fig

    # only show the top N most common ports
    top_ports = tcp_udp["dst_port"].value_counts().head(top_n_ports).index.tolist()
    filtered = tcp_udp[tcp_udp["dst_port"].isin(top_ports)].copy()

    # bin time into 5-second intervals
    filtered["time_bin"] = filtered["timestamp"].dt.floor("5s")

    pivot = filtered.groupby(["time_bin", "dst_port"]).size().reset_index(name="count")
    pivot_table = pivot.pivot(index="dst_port", columns="time_bin", values="count").fillna(0)

    fig = px.imshow(
        pivot_table,
        title="Port Activity Heatmap (Top Ports)",
        labels=dict(x="Time", y="Destination Port", color="Packets"),
        aspect="auto",
    )
    return fig
