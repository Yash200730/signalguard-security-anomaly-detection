
import pandas as pd
import numpy as np

FEATURE_COLUMNS = [
    "request_bytes", "response_bytes", "duration_ms", "is_error",
    "is_login", "failed_login", "requests_per_minute",
    "unique_urls_5min", "outbound_ratio", "large_payload"
]

def build_features(df: pd.DataFrame) -> pd.DataFrame:
    x = df.copy()
    x["timestamp"] = pd.to_datetime(x["timestamp"])
    x = x.sort_values(["src_ip", "timestamp"]).reset_index(drop=True)

    x["is_error"] = x["status"].isin(
        [400, 401, 403, 404, 405, 413, 429, 500, 502, 503]
    ).astype(int)
    x["is_login"] = x["uri"].str.lower().str.contains(
        "login|signin|auth", regex=True
    ).astype(int)
    x["failed_login"] = (
        (x["is_login"] == 1) & x["status"].isin([401, 403])
    ).astype(int)

    # Robust sliding-window features. Each row looks backward from its timestamp.
    rpm = np.zeros(len(x), dtype=float)
    unique5 = np.zeros(len(x), dtype=float)

    for ip, idx in x.groupby("src_ip", sort=False).groups.items():
        idx = list(idx)
        times = x.loc[idx, "timestamp"].tolist()
        uris = x.loc[idx, "uri"].tolist()
        left1 = left5 = 0

        for j in range(len(idx)):
            while left1 < j and (times[j] - times[left1]).total_seconds() > 60:
                left1 += 1
            while left5 < j and (times[j] - times[left5]).total_seconds() > 300:
                left5 += 1

            rpm[idx[j]] = j - left1 + 1
            unique5[idx[j]] = len(set(uris[left5:j+1]))

    x["requests_per_minute"] = rpm
    x["unique_urls_5min"] = unique5
    x["outbound_ratio"] = x["response_bytes"] / (x["request_bytes"] + 1)
    x["large_payload"] = (
        (x["request_bytes"] > 250_000) |
        (x["response_bytes"] > 500_000)
    ).astype(int)

    return x.sort_values("timestamp").reset_index(drop=True)

def get_ml_matrix(df: pd.DataFrame):
    return (
        df[FEATURE_COLUMNS]
        .replace([np.inf, -np.inf], np.nan)
        .fillna(0)
    )
