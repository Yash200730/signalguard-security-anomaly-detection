import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from detector import detect, rule_score
from feature_engineering import build_features


class FakeModel:
    def predict(self, matrix):
        return np.array([-1] + [1] * (len(matrix) - 1))

    def decision_function(self, matrix):
        return np.array([-0.15] + [0.15] * (len(matrix) - 1))


def row(timestamp, ip, uri="/", status=200):
    return {
        "timestamp": timestamp,
        "src_ip": ip,
        "method": "GET",
        "uri": uri,
        "status": status,
        "request_bytes": 300,
        "response_bytes": 900,
        "duration_ms": 50,
        "username": "demo",
        "dst_port": 443,
    }


class PipelineTests(unittest.TestCase):
    def test_rolling_features_are_separated_by_ip_and_window(self):
        data = pd.DataFrame([
            row("2026-01-01T00:00:00", "192.0.2.1", "/a"),
            row("2026-01-01T00:00:30", "192.0.2.1", "/b"),
            row("2026-01-01T00:00:40", "192.0.2.2", "/a"),
            row("2026-01-01T00:01:01", "192.0.2.1", "/a"),
        ])
        features = build_features(data)
        source = features[features["src_ip"] == "192.0.2.1"].sort_values("timestamp")
        self.assertEqual(source["requests_per_minute"].tolist(), [1.0, 2.0, 2.0])
        self.assertEqual(source["unique_urls_5min"].tolist(), [1.0, 2.0, 2.0])
        self.assertEqual(
            features.loc[features["src_ip"] == "192.0.2.2", "requests_per_minute"].item(),
            1.0,
        )

    def test_rules_explain_failed_login_burst(self):
        score, reasons = rule_score(pd.Series({
            "failed_login": 1, "requests_per_minute": 8, "response_bytes": 100,
            "request_bytes": 100, "unique_urls_5min": 1, "status": 401,
        }))
        self.assertEqual(score, 50)
        self.assertIn("brute-force-like login activity", reasons)

    def test_detection_combines_model_and_rule_scores(self):
        data = pd.DataFrame([
            row("2026-01-01T00:00:00", "192.0.2.1", "/login", 401),
            row("2026-01-01T00:00:01", "192.0.2.2"),
        ])
        result = detect(data, model=FakeModel())
        self.assertEqual(result["severity"].tolist(), ["HIGH", "NORMAL"])
        self.assertAlmostEqual(result["risk_score"].iloc[0], 62.0)
        self.assertTrue(result["is_anomaly"].iloc[0])
        self.assertIn("suspicious HTTP status", result["reasons"].iloc[0])


if __name__ == "__main__":
    unittest.main()
