import streamlit as st
import pandas as pd
import plotly.express as px
from pathlib import Path
from detection import load_model, predict_traffic
from severity import assess_severity
from solution import recommend_solution
from response import simulate_response

ROOT = Path(__file__).resolve().parent
DATA_DIR, MODEL_DIR = ROOT / "dataset", ROOT / "models"
SAMPLE_DATA = DATA_DIR / "network_traffic.csv"
CICIDS_URL = "https://huggingface.co/datasets/mettleatchu/cicids2017-ddos-dataset/resolve/main/cicids2017_ddos.csv"
SAMPLE_MODEL = MODEL_DIR / "sample_intrusion_model.joblib"
CICIDS_MODEL = MODEL_DIR / "cicids2017_intrusion_model.joblib"

st.set_page_config(page_title="Adaptive Network Intrusion Detection System", page_icon="🛡️", layout="wide")

# Custom cyber-security dashboard theme
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Manrope:wght@400;500;600;700;800&display=swap');
:root { --ink:#eaf4ff; --muted:#9eb2ca; --cyan:#55e6e0; --violet:#9b8cff; }
html, body, [data-testid="stAppViewContainer"] {
  background:
    radial-gradient(ellipse at 12% 8%, rgba(0,221,208,.16), transparent 32%),
    radial-gradient(ellipse at 88% 16%, rgba(130,91,255,.18), transparent 34%),
    linear-gradient(135deg,#07111f 0%,#0a1729 48%,#10152b 100%);
  color:var(--ink); font-family:'Manrope',sans-serif;
}
[data-testid="stAppViewContainer"]:before {
  content:""; position:fixed; inset:0; pointer-events:none; opacity:.16; z-index:0;
  background-image:linear-gradient(rgba(115,178,220,.12) 1px,transparent 1px),linear-gradient(90deg,rgba(115,178,220,.12) 1px,transparent 1px);
  background-size:38px 38px; mask-image:linear-gradient(to bottom,black,transparent 88%);
}
/* Subtle network-node decoration: connected dots, not a plain background. */
[data-testid="stAppViewContainer"]:after {
  content:""; position:fixed; inset:0; pointer-events:none; z-index:0; opacity:.20;
  background-image:
    radial-gradient(circle at 8% 28%, #55e6e0 0 2px, transparent 3px),
    radial-gradient(circle at 19% 42%, #9b8cff 0 2px, transparent 3px),
    radial-gradient(circle at 31% 18%, #55e6e0 0 2px, transparent 3px),
    radial-gradient(circle at 72% 24%, #9b8cff 0 2px, transparent 3px),
    radial-gradient(circle at 88% 48%, #55e6e0 0 2px, transparent 3px),
    radial-gradient(circle at 65% 76%, #9b8cff 0 2px, transparent 3px),
    linear-gradient(28deg, transparent 19.7%, rgba(85,230,224,.18) 19.85%, transparent 20.05%),
    linear-gradient(148deg, transparent 69.7%, rgba(155,140,255,.17) 69.85%, transparent 70.05%);
}
[data-testid="stHeader"] { background:rgba(5,13,25,.55); }
[data-testid="stSidebar"] { background:linear-gradient(180deg,rgba(9,24,42,.98),rgba(14,18,40,.98)); border-right:1px solid rgba(85,230,224,.18); }
.block-container { padding-top:2rem; padding-bottom:3rem; max-width:1450px; position:relative; z-index:1; }
.hero-panel { padding:26px 30px; margin:4px 0 25px; border:1px solid rgba(104,225,232,.27); border-radius:22px;
  background:linear-gradient(110deg,rgba(16,48,67,.88),rgba(32,30,70,.82));
  box-shadow:0 18px 55px rgba(0,0,0,.25),inset 0 1px 0 rgba(255,255,255,.08); position:relative; overflow:hidden; }
.hero-panel:after { content:""; position:absolute; width:240px;height:240px;right:-70px;top:-115px;border-radius:50%;
  background:radial-gradient(circle,rgba(85,230,224,.25),transparent 68%); }
.hero-kicker { color:var(--cyan); font:500 11px 'DM Mono',monospace; letter-spacing:3px; text-transform:uppercase; }
.hero-title { color:#f3f8ff; font-size:clamp(25px,3vw,38px); font-weight:800; letter-spacing:-1.2px; margin:7px 0 5px; }
.hero-sub { color:#b2c5da; font-size:14px; margin:0; }
[data-testid="stMetric"] { background:linear-gradient(145deg,rgba(22,49,70,.82),rgba(24,29,57,.82)); border:1px solid rgba(112,190,220,.2); padding:17px 18px; border-radius:16px; box-shadow:0 10px 28px rgba(0,0,0,.16); }
[data-testid="stMetricLabel"] { color:#a9bfd4 !important; }
[data-testid="stMetricValue"] { color:#f1fbff !important; }
[data-testid="stTabs"] [data-baseweb="tab-list"] { gap:8px; background:rgba(9,22,39,.72); padding:7px; border:1px solid rgba(117,177,215,.16); border-radius:14px; }
[data-testid="stTabs"] button[role="tab"] { color:#b8c9dc; border-radius:10px; padding:9px 16px; }
[data-testid="stTabs"] button[aria-selected="true"] { background:linear-gradient(100deg,rgba(25,175,176,.25),rgba(120,98,231,.25)); color:#fff; }
[data-testid="stDataFrame"], [data-testid="stTable"] { border:1px solid rgba(117,177,215,.18); border-radius:13px; overflow:hidden; }
.stButton>button, .stDownloadButton>button { border:1px solid rgba(85,230,224,.48); border-radius:10px; color:#efffff; background:linear-gradient(100deg,#087f87,#5146a6); font-weight:700; transition:.2s ease; }
.stButton>button:hover, .stDownloadButton>button:hover { border-color:#8df8ee; box-shadow:0 0 22px rgba(85,230,224,.22); transform:translateY(-1px); color:white; }
[data-baseweb="input"]>div, [data-baseweb="select"]>div, [data-testid="stFileUploader"] section { background:rgba(14,31,51,.88); border-color:rgba(117,177,215,.25); }
[data-testid="stAlert"] { border-radius:13px; }
h1,h2,h3 { color:#f0f7ff; }
p, label, [data-testid="stMarkdownContainer"] { color:#d4e2f1; }
footer { visibility:hidden; }
</style>
<div class="hero-panel">
  <div class="hero-kicker">NETWORK DEFENCE • MACHINE LEARNING</div>
  <div class="hero-title">◈ Adaptive Network Intrusion Detection</div>
  <p class="hero-sub">Intelligent traffic analysis · Threat classification · Risk insights</p>
</div>
""", unsafe_allow_html=True)
st.caption("CICIDS2017 dataset-based ML analysis + authorized metadata demo")

@st.cache_resource
def get_model(path_string):
    return load_model(Path(path_string))
@st.cache_data(show_spinner=False)
def load_cicids_dataset():
    return pd.read_csv(CICIDS_URL, low_memory=False)
csv_tab, live_tab, about_tab = st.tabs(["📁 Dataset Analysis", "📡 Live Metadata Demo", "ℹ️ About"])

with csv_tab:
    st.subheader("Network Traffic Analysis")

    data_choice = st.radio(
        "Choose Dataset",
        ["Sample Dataset", "CICIDS2017 DDoS Dataset", "Upload CSV"],
        horizontal=True
    )

    df = None
    model_path = None

    if data_choice == "Sample Dataset":
        if SAMPLE_DATA.exists():
            df = pd.read_csv(SAMPLE_DATA)
            model_path = SAMPLE_MODEL
        else:
            st.error("Sample dataset not found.")

    elif data_choice == "CICIDS2017 DDoS Dataset":
        try:
            with st.spinner("Downloading CICIDS2017 dataset from Hugging Face..."):
                df = load_cicids_dataset()
                model_path = CICIDS_MODEL
        except Exception as exc:
            st.error(f"Dataset download failed: {exc}")

    elif data_choice == "Upload CSV":
        uploaded_file = st.file_uploader(
            "Upload network traffic CSV",
            type=["csv"]
        )

        if uploaded_file is not None:
            df = pd.read_csv(uploaded_file, low_memory=False)
            model_path = SAMPLE_MODEL
        else:
            st.info("Please upload a CSV file.")

    if df is not None:
        if model_path is None or not model_path.exists():
            st.warning("Model file not found. Open VS Code terminal and run: python train_model.py")
        else:
            try:
                with st.spinner("Analyzing traffic records..."):
                    model = get_model(str(model_path))
                    result = predict_traffic(model, df)
                    result = assess_severity(result)
                    result["Recommended Solution"] = result.apply(recommend_solution, axis=1)
                total = len(result)
                suspicious = int((result["Prediction"] == "Suspicious").sum())
                normal = total - suspicious
                high_critical = int(result["Severity"].isin(["High", "Critical"]).sum())
                a,b,c,d = st.columns(4)
                a.metric("Total flows", f"{total:,}")
                b.metric("Normal", f"{normal:,}")
                c.metric("Suspicious", f"{suspicious:,}")
                d.metric("High / Critical", f"{high_critical:,}")
                left,right = st.columns(2)
                with left:
                    counts = result["Prediction"].value_counts().rename_axis("Traffic").reset_index(name="Count")
                    st.plotly_chart(px.pie(counts, names="Traffic", values="Count", title="Normal vs suspicious"), use_container_width=True)
                with right:
                    sev = result["Severity"].value_counts().reindex(["Low","Medium","High","Critical"], fill_value=0).rename_axis("Severity").reset_index(name="Count")
                    st.plotly_chart(px.bar(sev, x="Severity", y="Count", title="Severity distribution"), use_container_width=True)
                st.markdown("### Find and inspect traffic records")
                f1, f2, f3 = st.columns([2, 1, 1])
                with f1:
                    search_text = st.text_input("Search records", placeholder="Search DDoS, Suspicious, Critical...")
                with f2:
                    prediction_filter = st.selectbox("Prediction", ["All", "Suspicious", "Normal"])
                with f3:
                    severity_filter = st.selectbox("Severity", ["All", "Critical", "High", "Medium", "Low"])
                filtered = result
                if prediction_filter != "All":
                    filtered = filtered[filtered["Prediction"] == prediction_filter]
                if severity_filter != "All":
                    filtered = filtered[filtered["Severity"] == severity_filter]
                if search_text.strip():
                    searchable = filtered.astype(str).apply(lambda col: col.str.contains(search_text.strip(), case=False, na=False))
                    filtered = filtered[searchable.any(axis=1)]
                st.caption(f"Showing {min(len(filtered), 500):,} of {len(filtered):,} matching records (maximum 500 displayed for smooth performance).")
                preferred = ["Prediction","Confidence","Suspicious Probability","Severity","Risk Score","Threat Category","Recommended Solution"]
                st.dataframe(filtered[preferred].head(500), use_container_width=True, hide_index=True, height=360)
                if not filtered.empty:
                    st.markdown("### Record details and recommended response")
                    selected_index = st.selectbox(
                        "Choose a record to inspect",
                        options=list(filtered.index[:500]),
                        format_func=lambda idx: f"Record {int(idx)+1} • {filtered.loc[idx, 'Prediction']} • {filtered.loc[idx, 'Severity']} • {filtered.loc[idx, 'Threat Category']}"
                    )
                    row = filtered.loc[selected_index]
                    r1, r2, r3 = st.columns(3)
                    r1.metric("Selected prediction", str(row["Prediction"]))
                    r2.metric("Severity", str(row["Severity"]))
                    r3.metric("Risk score", str(row["Risk Score"]))
                    st.info(f"**Threat pattern:** {row['Threat Category']}\n\n**Initial recommendation:** {row['Recommended Solution']}")
                    if row["Prediction"] == "Suspicious":
                        category = str(row.get("Threat Category", "")).lower()
                        st.markdown("#### Recommended response steps")
                        if "ddos" in category:
                            steps = ["Create an incident alert and notify the network administrator.", "Compare aggregate traffic volume and request rates with the normal baseline.", "Check service availability and server health using authorized monitoring tools.", "Ask the administrator to review provider or cloud DDoS-protection and rate-limiting options.", "Preserve relevant logs and verify the finding before declaring an incident."]
                        elif "port-scan" in category:
                            steps = ["Notify the network administrator for review.", "Check whether the observed service-discovery activity is expected in this environment.", "Review exposed services and access policies through approved administration tools.", "Record the finding and verify against authorized logs."]
                        elif "connection failures" in category:
                            steps = ["Review authentication and connection-failure logs.", "Check whether a known application or user could explain the failures.", "Ask the administrator to verify account and service health.", "Record the finding for follow-up."]
                        else:
                            steps = ["Create an alert for administrator review.", "Compare the flow with the normal traffic baseline.", "Review related application and network logs using authorized access.", "Verify the prediction before taking operational action."]
                        for n, step in enumerate(steps, 1):
                            st.markdown(f"**{n}.** {step}")
                        st.warning("This is decision support, not proof of an attack. Do not automatically block traffic based only on this prediction.")
                        if st.button("Run safe response simulation", key="safe_response_selected"):
                            st.success("Safe response simulation completed. No real network settings were changed.")
                            st.json(simulate_response(row))
                    else:
                        st.success("No suspicious pattern was predicted for this record. Continue routine monitoring.")
                else:
                    st.info("No records match the selected search and filters.")
                st.download_button("Download full analysis report (CSV)", result.to_csv(index=False).encode("utf-8"),
                                   "intrusion_detection_report.csv", "text/csv")
            except Exception as exc:
                st.error(f"Could not analyze this CSV: {exc}")
                st.caption("CICIDS2017 model expects the same flow-feature columns used during training.")

with live_tab:
    st.subheader("Short-duration live packet-metadata demo")
    st.warning("Use only on your own device/network or where you have explicit permission. This demo does not inspect payloads, save IP addresses, block traffic, or change firewall settings.")
    consent = st.checkbox("I own this device/network or have permission to monitor it.")
    duration = st.slider("Capture duration (seconds)", 5, 30, 10)
    interface = st.text_input("Network interface (optional)", help="Leave blank to use the default interface.")
    if st.button("Start authorized metadata capture", disabled=not consent):
        try:
            from live_monitor import capture_metadata
            with st.spinner(f"Capturing aggregate metadata for {duration} seconds..."):
                st.session_state["live_result"] = capture_metadata(duration, interface.strip() or None)
        except Exception as exc:
            st.error(str(exc))
            st.info("On Windows, packet capture may require Npcap and appropriate permissions.")
    live = st.session_state.get("live_result")
    if live:
        a,b,c = st.columns(3)
        a.metric("IP packets", live["packet_count"])
        b.metric("Unique destination ports", live["unique_destination_ports"])
        c.metric("Packets / second", live["packet_rate_per_second"])
        st.write("**Demo assessment:**", live["status"])
        st.write("**Indicator severity:**", live["severity"])
        st.write("**Protocol counts:**", live["protocol_counts"])
        st.write("**Indicators:**", live["indicators"] or ["No configured threshold was crossed."])
        st.info(live["privacy"])
        st.caption("This uses simple illustrative thresholds, not the trained CICIDS model or a validated production IDS.")
        if st.button("Record safe response simulation for live result"):
            st.success("Review simulation recorded. No network changes were made.")
            st.json({"action":"Create review alert for administrator","real_world_changes":"None"})
        st.download_button("Download live summary", pd.DataFrame([live]).to_csv(index=False).encode("utf-8"),
                           "live_capture_summary.csv", "text/csv")

with about_tab:
    st.subheader("Project scope and limitations")
    st.markdown("""
    - **CICIDS2017 mode:** Random Forest binary classifier trained on the supplied CICIDS2017 CSV. BENIGN is mapped to Normal; non-BENIGN labels are mapped to Suspicious.
    - **Sample mode:** Keeps the original synthetic teaching dataset and its separate model.
    - **Live mode:** Separate short-window aggregate packet-metadata demonstration; it does not use the CICIDS model.
    - **Risk score:** An educational indicator based on model probability and a small transparent rule adjustment, not a calibrated probability of real-world harm.
    - **Limitations:** This copy uses one CICIDS2017 DDoS CSV, so it is a BENIGN-vs-DDoS demonstration, not a detector for every attack type. CICIDS2017 is a historical benchmark dataset; results on it do not guarantee real-world detection performance.
    - **Safety:** No automatic blocking, firewall changes, or network-device changes are performed.
    """)
