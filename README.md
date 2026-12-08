# 🛡️ SignalGuard

![SignalGuard project banner](assets/banner.svg)

**Explainable security anomaly detection for HTTP-style logs.** SignalGuard scores a synthetic traffic sample with an Isolation Forest model and transparent detection rules, then presents the results in a Streamlit dashboard.

![Python checks](https://github.com/Yash200730/signalguard-security-anomaly-detection/actions/workflows/ci.yml/badge.svg)

## What this project shows

| Capability | Implementation |
| --- | --- |
| Unsupervised anomaly detection | Isolation Forest trained on request size, response size, latency, status, login, and sliding-window traffic features |
| Explainable alerts | Rules flag failed login bursts, high request rates, oversized requests or responses, many contacted URLs, and suspicious HTTP statuses |
| Risk prioritization | Weighted ML score (60%) and rule score (40%), mapped to four severity levels |
| Analyst workflow | Dashboard with severity and source IP filters, charts, ranked alerts, and CSV export |
| Event storage | Scored batch is saved to a local SQLite table |

## Try it locally

Requires Python 3.10+.

```bash
git clone https://github.com/Yash200730/signalguard-security-anomaly-detection.git
cd signalguard-security-anomaly-detection
python -m venv .venv
```

Activate the environment:

```powershell
# Windows PowerShell
.venv\Scripts\Activate.ps1
```

```bash
# macOS / Linux
source .venv/bin/activate
```

Install and launch:

```bash
pip install -r requirements.txt
streamlit run dashboard/app.py
```

The dashboard trains its model on the included synthetic sample at startup. Open the local URL printed by Streamlit. It writes scored events to `data/security_events.db`, which is excluded from Git.

To create a fresh synthetic dataset or save a trained model separately:

```bash
python src/generate_logs.py
python src/train_model.py
```

## How it works

```mermaid
flowchart LR
  A[Synthetic HTTP-style logs] --> B[Per-IP sliding-window features]
  B --> C[Isolation Forest]
  B --> D[Explainable rules]
  C --> E[Risk score and severity]
  D --> E
  E --> F[Streamlit dashboard]
  E --> G[SQLite event table]
```

For each source IP, the feature pipeline calculates requests in the trailing 60 seconds and distinct URLs in the trailing five minutes. It also derives error, login, payload size, and outbound-ratio signals. The model's decision score is transformed into a 0–100 anomaly score. The final risk score is `0.60 × ML anomaly score + 0.40 × rule score`.

| Risk score | Severity |
| --- | --- |
| 0–29 | Normal |
| 30–59 | Suspicious |
| 60–79 | High |
| 80–100 | Critical |

These thresholds are demo heuristics; they are not calibrated incident probabilities.

### Included sample run

With the checked-in 4,700-event synthetic dataset and the fixed model seed, the current pipeline marks **376 ML anomalies**, **602 suspicious events**, and **2 high-severity events**. There are no critical-severity events in this sample. These counts describe this generated dataset, not detector accuracy.

## Project layout

```text
dashboard/app.py          Streamlit analyst view
src/generate_logs.py      Synthetic traffic generator
src/feature_engineering.py  Per-IP time-window features
src/train_model.py        Isolation Forest training
src/detector.py           Rule and ML scoring
src/database.py           SQLite batch snapshot
data/security_logs.csv    Synthetic demo sample
tests/test_pipeline.py    Feature and scoring tests
```

## Check the pipeline

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs syntax checks and these tests on every push and pull request.

## Scope and next steps

This is a **batch analysis demo**, not a real-time monitor or a production intrusion-detection system. The included data is synthetic, and the model is trained and scored on the same sample. The attack scenarios are generated patterns, so dashboard counts should not be read as measured detection accuracy.

For a production-oriented extension, I would separate training and evaluation data, report precision and false-positive rates on labeled events, validate incoming schemas, and connect an authorized streaming log source. The current version focuses on a runnable pipeline and interpretable analyst output.

## Resume bullet

Built a Python security analytics demo that engineers per-IP traffic-window features, combines Isolation Forest with explainable detection rules, stores scored events in SQLite, and visualizes prioritized alerts in Streamlit.
