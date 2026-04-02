
import json
import pandas as pd


def to_json(alerts_df):
    if alerts_df.empty:
        return json.dumps({"alerts": [], "total_count": 0}, indent=2)

    # need to convert timestamps to strings for JSON
    df_copy = alerts_df.copy()
    df_copy["timestamp"] = df_copy["timestamp"].astype(str)

    report = {
        "report_metadata": {
            "total_alerts": len(df_copy),
            "severity_breakdown": df_copy["severity"].value_counts().to_dict(),
            "rules_triggered": df_copy["rule_title"].unique().tolist(),
        },
        "alerts": df_copy.to_dict(orient="records"),
    }

    return json.dumps(report, indent=2)


def to_csv(alerts_df):
    if alerts_df.empty:
        return "timestamp,rule_id,rule_title,severity,src_ip,dst_ip,details,mitre_technique_id\n"
    return alerts_df.to_csv(index=False)
