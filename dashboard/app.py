"""Streamlit dashboard for the synthetic security log demo."""

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from database import save_events  # noqa: E402
from detector import detect  # noqa: E402
from train_model import fit_model  # noqa: E402

DATA_PATH = ROOT / "data" / "security_logs.csv"
SEVERITIES = ["NORMAL", "SUSPICIOUS", "HIGH", "CRITICAL"]

st.set_page_config(page_title="SignalGuard | Security analytics", page_icon="🛡️", layout="wide")
st.markdown(
    """
    <style>
    .stApp {background: #0b1220; color: #e2e8f0;}
    [data-testid="stSidebar"] {background: #111c2f;}
    [data-testid="stMetric"] {
        background: #15233a; border: 1px solid #253852;
        border-radius: 14px; padding: 14px 18px;
    }
    [data-testid="stMetricLabel"] {color: #94a3b8;}
    h1, h2, h3 {color: #f8fafc;}
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_data
def load_data() -> pd.DataFrame:
    return pd.read_csv(DATA_PATH)


@st.cache_resource
def load_model():
    return fit_model(load_data())


st.title("🛡️ SignalGuard")
st.caption("Security log anomaly detection · Isolation Forest + explainable rules · synthetic demo")

if not DATA_PATH.exists():
    st.error("Sample logs are missing. Run `python src/generate_logs.py` from the project root.")
    st.stop()
with st.spinner("Scoring security events..."):
    results = detect(load_data(), model=load_model())
    save_events(results)

st.sidebar.header("Explore events")
severity = st.sidebar.multiselect(
    "Severity", SEVERITIES, default=["SUSPICIOUS", "HIGH", "CRITICAL"]
)
ip_filter = st.sidebar.multiselect("Source IP", sorted(results["src_ip"].unique()))
st.sidebar.divider()
st.sidebar.caption("This is a batch analysis of synthetic HTTP-style logs, not a live network monitor.")

filtered = results[results["severity"].isin(severity)].copy()
if ip_filter:
    filtered = filtered[filtered["src_ip"].isin(ip_filter)]

first = pd.to_datetime(results["timestamp"]).min()
last = pd.to_datetime(results["timestamp"]).max()
st.caption(f"Sample window: {first:%d %b %Y, %H:%M} → {last:%d %b %Y, %H:%M} · {len(results):,} events")

c1, c2, c3, c4 = st.columns(4)
c1.metric("Events scored", f"{len(results):,}")
c2.metric("ML anomalies", f"{int(results['is_anomaly'].sum()):,}")
c3.metric("High / critical", f"{int(results['severity'].isin(['HIGH', 'CRITICAL']).sum()):,}")
c4.metric("Highest risk", f"{results['risk_score'].max():.0f} / 100")

st.divider()
left, right = st.columns(2)
with left:
    counts = results["severity"].value_counts().reindex(SEVERITIES, fill_value=0).reset_index()
    counts.columns = ["severity", "events"]
    st.markdown("#### Events by severity")
    st.bar_chart(counts.set_index("severity")["events"])
with right:
    hourly = results.assign(bucket=pd.to_datetime(results["timestamp"]).dt.floor("10min"))
    trend = hourly.groupby("bucket", as_index=False)["risk_score"].mean()
    st.markdown("#### Average risk over time")
    st.line_chart(trend.set_index("bucket")["risk_score"])

st.subheader("Security alerts")
st.caption("Filter by severity or source IP. Risk combines the ML anomaly score (60%) and rule score (40%).")
alerts = filtered[filtered["severity"] != "NORMAL"].sort_values("risk_score", ascending=False)
columns = ["timestamp", "src_ip", "method", "uri", "status", "risk_score", "severity", "reasons"]
if alerts.empty:
    st.info("No alerts match the current filters.")
else:
    st.dataframe(alerts[columns], use_container_width=True, hide_index=True)
    st.download_button(
        "Download filtered alerts as CSV", alerts[columns].to_csv(index=False),
        file_name="signalguard_alerts.csv", mime="text/csv",
    )

st.subheader("Source IP summary")
top = results.groupby("src_ip").agg(
    events=("src_ip", "size"),
    avg_risk=("risk_score", "mean"),
    max_risk=("risk_score", "max"),
    alerts=("severity", lambda values: (values != "NORMAL").sum()),
).sort_values("max_risk", ascending=False).head(15).reset_index()
st.dataframe(top, use_container_width=True, hide_index=True)
