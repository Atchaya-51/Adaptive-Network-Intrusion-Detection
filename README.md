# Adaptive Network Intrusion Detection System

Updated educational project with two separate Random Forest models:
1. CICIDS2017 BENIGN-vs-DDoS binary classification.
2. Original synthetic sample dataset model.

## Add CICIDS2017 data
Copy the extracted `Friday-WorkingHours-Afternoon-DDoS` CSV into `dataset/` and rename it:
`cicids2017_ddos.csv`

The ZIP does not include the large external CICIDS2017 dataset.

## Windows setup
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python train_model.py
streamlit run app.py
```

## How it works
- `train_model.py`: trains separate models for the sample and CICIDS datasets, using a held-out test split and a preprocessing pipeline.
- `detection.py`: loads the matching model and predicts Normal or Suspicious.
- `severity.py`: adds a transparent educational risk score.
- `solution.py`: suggests a human-reviewed next step.
- `response.py`: threat-specific, text-only response simulation; it never changes network settings.
- Dashboard search and filters: search records by text and filter by prediction/severity; the table limits on-screen rows for smoother performance.
- Recommended response panel: shows threat-specific administrator-review steps and a safe simulation for the selected suspicious record.
- `live_monitor.py`: optional aggregate metadata demonstration for an explicitly authorized device/network.
- `app.py`: Streamlit dashboard and CSV report.

## Important limitations
The supplied CICIDS CSV is the Friday afternoon DDoS flow file. This project therefore demonstrates BENIGN-vs-DDoS classification only; it does not classify every CICIDS2017 attack category. CICIDS2017 is a historical benchmark, not a guarantee of real-world performance. The displayed accuracy is calculated on a held-out split from this file and should not be treated as production performance. Live mode is separate from the trained ML model and uses illustrative thresholds. No packet payloads, IP addresses, firewall rules, or network settings are changed.

## Viva summary
The CICIDS2017 CSV contains labelled network-flow records. The training module removes identifier/label columns from the input features, handles missing and infinite numeric values through a preprocessing pipeline, and trains a Random Forest classifier. The model predicts Normal for BENIGN records and Suspicious for DDoS-labelled records. A separate severity module provides an explainable risk indicator, and the recommendation/response modules support human review.

## Dashboard appearance
The Streamlit interface uses a custom dark cyber-security theme with a subtle network grid and connected-node decorations, teal/violet highlights, glass-style metric cards, and a dedicated project header. Internet access is only needed to load the optional Google font; the dashboard styling itself is local.
