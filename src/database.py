import sqlite3
from contextlib import closing
from pathlib import Path

DB = Path(__file__).resolve().parents[1] / "data" / "security_events.db"

def save_events(df):
    Path(DB).parent.mkdir(parents=True, exist_ok=True)
    cols = [
        "timestamp", "src_ip", "method", "uri", "status",
        "request_bytes", "response_bytes", "duration_ms", "username",
        "dst_port", "ml_anomaly_score", "rule_score", "risk_score",
        "severity", "is_anomaly", "reasons"
    ]
    with closing(sqlite3.connect(DB)) as conn:
        df[cols].to_sql("security_events", conn, if_exists="replace", index=False)

def load_events():
    import pandas as pd
    if not Path(DB).exists():
        return pd.DataFrame()
    with closing(sqlite3.connect(DB)) as conn:
        df = pd.read_sql_query("SELECT * FROM security_events", conn)
    return df
