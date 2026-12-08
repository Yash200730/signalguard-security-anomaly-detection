from pathlib import Path
import joblib
from sklearn.ensemble import IsolationForest
from feature_engineering import build_features, get_ml_matrix

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "security_logs.csv"
MODEL = ROOT / "models" / "isolation_forest.pkl"

def fit_model(df):
    features = build_features(df)
    X = get_ml_matrix(features)

    model = IsolationForest(
        n_estimators=100,
        contamination=0.08,
        random_state=42,
        n_jobs=-1
    )
    model.fit(X)
    return model


def train():
    import pandas as pd
    model = fit_model(pd.read_csv(DATA))
    Path(MODEL).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model}, MODEL)
    print(f"Model saved to {MODEL}")

if __name__ == "__main__":
    train()
