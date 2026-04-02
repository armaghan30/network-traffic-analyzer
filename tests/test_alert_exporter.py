"""Tests for alert export module."""

import json
import pandas as pd

from src.export.alert_exporter import to_json, to_csv


def _sample_alerts():
    return pd.DataFrame([
        {
            "timestamp": pd.Timestamp("2024-01-01 00:00:00"),
            "rule_id": "rule-001-syn-flood",
            "rule_title": "SYN Flood Detected",
            "severity": "high",
            "src_ip": "10.0.0.50",
            "dst_ip": "10.0.0.100",
            "details": "150 SYN packets in 10s",
            "mitre_technique_id": "T1498.001",
        }
    ])


class TestAlertExporter:
    def test_json_export(self):
        result = to_json(_sample_alerts())
        data = json.loads(result)
        assert "alerts" in data
        assert data["report_metadata"]["total_alerts"] == 1

    def test_csv_export(self):
        result = to_csv(_sample_alerts())
        lines = result.strip().split("\n")
        assert len(lines) == 2  # header + 1 row
        assert "rule_id" in lines[0]

    def test_empty_json(self):
        empty = pd.DataFrame(columns=["timestamp", "rule_id", "rule_title", "severity",
                                        "src_ip", "dst_ip", "details", "mitre_technique_id"])
        result = to_json(empty)
        data = json.loads(result)
        assert data["total_count"] == 0

    def test_empty_csv(self):
        empty = pd.DataFrame(columns=["timestamp", "rule_id", "rule_title", "severity",
                                        "src_ip", "dst_ip", "details", "mitre_technique_id"])
        result = to_csv(empty)
        assert "timestamp" in result
