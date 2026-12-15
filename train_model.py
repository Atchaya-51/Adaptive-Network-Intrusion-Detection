from pathlib import Path
import warnings
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "dataset"
MODEL_DIR = ROOT / "models"
SAMPLE_PATH = DATA_DIR / "network_traffic.csv"
CICIDS_PATH = DATA_DIR / "cicids2017_ddos.csv"

def clean_columns(df):
    df = df.copy()
    df.columns = [str(c).replace("\ufeff", "").strip() for c in df.columns]
    return df

def train_and_save(X, y, model_path, description):
    # Remove columns that contain no usable values or only one value.
    X = X.replace([np.inf, -np.inf], np.nan)
    keep = [c for c in X.columns if X[c].notna().any() and X[c].nunique(dropna=True) > 1]
    X = X[keep].apply(pd.to_numeric, errors="coerce")
    if X.empty or len(keep) == 0:
        raise ValueError(f"{description}: no usable numeric features found.")
    counts = y.value_counts()
    if len(counts) < 2 or counts.min() < 2:
        raise ValueError(f"{description}: training data must contain at least 2 examples of each class.")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )
    pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("classifier", RandomForestClassifier(
            n_estimators=100, max_depth=18, min_samples_leaf=2,
            class_weight="balanced_subsample", random_state=42, n_jobs=-1
        ))
    ])
    pipeline.fit(X_train, y_train)
    pred = pipeline.predict(X_test)
    print(f"\n{description} — held-out test results")
    print(f"Accuracy: {accuracy_score(y_test, pred) * 100:.2f}%")
    print(classification_report(y_test, pred, zero_division=0))
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": pipeline, "features": keep, "classes": list(pipeline.classes_),
                 "description": description}, model_path)
    print(f"Saved: {model_path}")
    print(f"Features used: {len(keep)}")

def train_sample():
    if not SAMPLE_PATH.exists():
        print("Sample dataset not found; skipping sample model.")
        return
    df = clean_columns(pd.read_csv(SAMPLE_PATH))
    if "label" not in df.columns:
        raise ValueError("Sample CSV must contain a 'label' column.")
    feature_cols = ["duration", "packet_count", "bytes_sent", "bytes_received",
                    "failed_connections", "unique_ports", "connection_rate", "avg_packet_size"]
    missing = [c for c in feature_cols if c not in df.columns]
    if missing:
        raise ValueError("Sample CSV missing columns: " + ", ".join(missing))
    y = df["label"].astype(str).str.strip().str.title()
    y = y.replace({"Benign": "Normal"})
    X = df[feature_cols].apply(pd.to_numeric, errors="coerce")
    train_and_save(X, y, MODEL_DIR / "sample_intrusion_model.joblib", "Synthetic sample dataset")

def train_cicids():
    if not CICIDS_PATH.exists():
        print("\nCICIDS2017 CSV not found. To train this model, copy the file to:")
        print(CICIDS_PATH)
        return
    print("\nLoading CICIDS2017 CSV (this may take a little time)...")
    df = clean_columns(pd.read_csv(CICIDS_PATH, low_memory=False))
    label_col = next((c for c in df.columns if c.lower() == "label"), None)
    if label_col is None:
        raise ValueError("CICIDS CSV must contain a 'Label' column.")
    labels = df[label_col].astype(str).str.strip().str.upper()
    y = labels.map(lambda v: "Normal" if v == "BENIGN" else "Suspicious")
    valid = y.notna()
    df, y = df.loc[valid], y.loc[valid]
    # Exclude labels and identifiers; train only on numeric flow measurements.
    excluded = {label_col.lower(), "flow id", "source ip", "destination ip", "timestamp"}
    candidate_cols = [c for c in df.columns if c.lower() not in excluded]
    X = df[candidate_cols].apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)
    # Drop columns that are entirely non-numeric.
    X = X.dropna(axis=1, how="all")
    if X.shape[1] == 0:
        raise ValueError("No numeric CICIDS flow features were found.")
    train_and_save(X, y, MODEL_DIR / "cicids2017_intrusion_model.joblib",
                   "CICIDS2017 BENIGN vs DDoS (binary classification)")

def main():
    warnings.filterwarnings("ignore", category=RuntimeWarning)
    train_sample()
    train_cicids()
    print("\nTraining step finished. Models are saved in the models folder.")

if __name__ == "__main__":
    main()
