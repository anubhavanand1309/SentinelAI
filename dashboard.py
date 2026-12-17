"""
dashboard.py  -  SentinelAI analyst dashboard (Streamlit)

Run from the SentinelAI folder:   py -m streamlit run dashboard.py

Shows the incidents, why each was flagged, its minute-by-minute behaviour and the
flows behind it. Ground truth is hidden unless "Evaluation mode" is ticked.
"""

from pathlib import Path

import pandas as pd
import streamlit as st

RES = Path("results")
WINDOWS = Path("data/processed/window_scores.parquet")
FLOWS = Path("data/processed/flows_clean.parquet")

st.set_page_config(page_title="SentinelAI", layout="wide")


@st.cache_data
def load():
    inc = pd.read_csv(RES / "incidents.csv", parse_dates=["start", "end", "last_window"])
    win = pd.read_parquet(WINDOWS)
    prof = pd.read_csv(RES / "benign_profile.csv", index_col=0)
    return inc, win, prof


@st.cache_data
def load_flows(ip, start, end):
    cols = ["flow_id", "source_ip", "destination_ip", "destination_port", "timestamp",
            "Flow Duration", "Total Fwd Packets", "Total Backward Packets"]
    f = pd.read_parquet(FLOWS, columns=cols)
    return f[(f["source_ip"] == ip) & (f["timestamp"] >= start) & (f["timestamp"] < end)].sort_values("timestamp")


if not (RES / "incidents.csv").exists():
    st.error("results/incidents.csv not found. Run run_all.bat first.")
    st.stop()

inc, win, prof = load()
score_col = "ens_score" if "ens_score" in win.columns else "if_score"

st.title("SentinelAI: incident investigation")
st.sidebar.header("Filters")
days = sorted(inc["start"].dt.strftime("%Y-%m-%d").unique())
day = st.sidebar.selectbox("Day", ["all"] + days)
detector = st.sidebar.text_input("Detector contains", "", help="e.g. login_flood, random_forest")
min_score = st.sidebar.slider("Minimum score", 0.0, float(inc["peak_score"].max()), 0.0)
min_minutes = st.sidebar.slider("Minimum alarmed minutes", 1, 10, 2, help="Real attacks last; single-minute alarms are mostly noise")
evaluation = st.sidebar.checkbox("Evaluation mode (show ground truth)")

view = inc[(inc["peak_score"] >= min_score) & (inc["alarmed_windows"] >= min_minutes)]
if day != "all":
    view = view[view["start"].dt.strftime("%Y-%m-%d") == day]
if detector:
    view = view[view["detectors"].fillna("").str.contains(detector)]
view = view.sort_values("peak_score", ascending=False)

a, b, c = st.columns(3)
a.metric("Incidents shown", len(view))
b.metric("Alarmed minutes", int(view["alarmed_windows"].sum()))
c.metric("Source IPs", view["source_ip"].nunique())
if evaluation and len(view):
    st.info(f"Evaluation: {view['contains_attack'].mean():.1%} of the incidents shown contain a real attack.")

cols = ["incident_id", "source_ip", "start", "duration_min", "alarmed_windows", "flows", "peak_score", "detectors"]
if evaluation:
    cols.append("contains_attack")
st.dataframe(view[cols], hide_index=True)

if len(view):
    chosen = st.selectbox("Open an incident", view["incident_id"],
                          format_func=lambda i: f"#{i}  {view.set_index('incident_id').loc[i, 'source_ip']}")
    row = inc[inc["incident_id"] == chosen].iloc[0]
    wins = win[(win["source_ip"] == row["source_ip"]) & (win["window"] >= row["start"]) & (win["window"] < row["end"])]
    wins = wins.sort_values("window")

    st.subheader(f"Incident #{chosen}: {row['source_ip']}")
    st.write(f"{row['start']:%Y-%m-%d %H:%M} to {row['end']:%H:%M}  |  detected by: {row['detectors']}")

    left, right = st.columns(2)
    left.caption("Flows per minute")
    left.line_chart(wins.set_index("window")["n_flows"])
    right.caption("Detector score per minute")
    right.line_chart(wins.set_index("window")[score_col])

    st.markdown("**Why it was flagged** (peak minute against normal Monday behaviour)")
    peak = wins.loc[wins[score_col].idxmax()]
    why = pd.DataFrame({
        "value": [peak[f] for f in prof.index],
        "normal_median": prof["median"].values,
        "normal_p99": prof["p99"].values,
    }, index=prof.index)
    why["times_above_p99"] = (why["value"] / why["normal_p99"].clip(lower=1e-9)).round(1)
    st.dataframe(why.sort_values("times_above_p99", ascending=False).head(6))

    if st.button("Show the flows behind this incident (evidence)"):
        flows = load_flows(row["source_ip"], row["start"], row["end"])
        st.write(f"{len(flows):,} flows; showing the first 200")
        st.dataframe(flows.head(200), hide_index=True)
