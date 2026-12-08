from pathlib import Path
import joblib
import numpy as np
import pandas as pd

from feature_engineering import build_features, get_ml_matrix

MODEL_PATH = Path(__file__).resolve().parents[1] / "models" / "isolation_forest.pkl"

def rule_score(row):
    score = 0
    reasons = []

    if row["failed_login"] >= 1 and row["requests_per_minute"] >= 8:
        score += 45
        reasons.append("brute-force-like login activity")

    if row["requests_per_minute"] >= 30:
        score += 25
        reasons.append("high request rate")

    if row["response_bytes"] >= 1_000_000:
        score += 30
        reasons.append("large outbound response")

    if row["request_bytes"] >= 500_000:
        score += 25
        reasons.append("unusually large request payload")

    if row["unique_urls_5min"] >= 15:
        score += 20
        reasons.append("many unique URLs contacted")

    if row["status"] in [401, 403, 413, 429]:
        score += 5
        reasons.append(f"suspicious HTTP status {int(row['status'])}")

    return min(score, 100), reasons

def detect(df: pd.DataFrame, model=None):
    features = build_features(df)
    if model is None:
        model = joblib.load(MODEL_PATH)["model"]

    X = get_ml_matrix(features)
    prediction = model.predict(X)
    raw = model.decision_function(X)

    # Lower decision_function = more anomalous.
    anomaly = np.clip((0.15 - raw) / 0.30 * 100, 0, 100)

    rule_scores, reasons = [], []
    for _, row in features.iterrows():
        s, r = rule_score(row)
        rule_scores.append(s)
        reasons.append(r)

    features["ml_anomaly_score"] = anomaly
    features["rule_score"] = rule_scores
    features["risk_score"] = np.clip(
        0.6 * features["ml_anomaly_score"] + 0.4 * features["rule_score"], 0, 100
    )

    def severity(s):
        if s >= 80: return "CRITICAL"
        if s >= 60: return "HIGH"
        if s >= 30: return "SUSPICIOUS"
        return "NORMAL"

    features["severity"] = features["risk_score"].map(severity)
    features["is_anomaly"] = prediction == -1
    features["reasons"] = [", ".join(r) if r else "ML anomaly pattern" if a else "normal" 
                           for r, a in zip(reasons, features["is_anomaly"])]

    return features
