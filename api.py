"""
api.py  -  SentinelAI backend (FastAPI)

Serves the pipeline's results over HTTP. Ground-truth fields are hidden unless a
request passes evaluation=true, so a normal "analyst" view never sees them.

Run from the SentinelAI folder:   py -m uvicorn api:app --reload
Then open http://127.0.0.1:8000/docs  (interactive page to try every endpoint)
"""

import json
from functools import lru_cache
from pathlib import Path

import pandas as pd
from fastapi import FastAPI, HTTPException

RES = Path("results")
WINDOWS = Path("data/processed/window_scores.parquet")
FLOWS = Path("data/processed/flows_clean.parquet")
GROUND_TRUTH = ["contains_attack", "attack_windows"]

app = FastAPI(title="SentinelAI", description="Incident API for the SentinelAI detection pipeline")


@lru_cache(maxsize=1)
def load_incidents():
    return pd.read_csv(RES / "incidents.csv", parse_dates=["start", "end", "last_window"])


@lru_cache(maxsize=1)
def load_windows():
    return pd.read_parquet(WINDOWS)


@lru_cache(maxsize=1)
def load_flows():
    # no attack_label here: evidence is shown without the answer key
    cols = ["flow_id", "source_ip", "destination_ip", "destination_port", "timestamp",
            "Flow Duration", "Total Fwd Packets", "Total Backward Packets"]
    return pd.read_parquet(FLOWS, columns=cols)


def as_records(df, evaluation=False):
    if not evaluation:
        df = df.drop(columns=[c for c in GROUND_TRUTH if c in df.columns])
    return json.loads(df.to_json(orient="records", date_format="iso"))


def get_incident(incident_id: int):
    inc = load_incidents()
    row = inc[inc["incident_id"] == incident_id]
    if row.empty:
        raise HTTPException(status_code=404, detail="no such incident")
    return row.iloc[0]


@app.get("/health")
def health():
    return {"status": "ok", "incidents": len(load_incidents())}


@app.get("/incidents")
def list_incidents(min_score: float = 0.0, min_minutes: int = 2, detector: str = "", day: str = "", limit: int = 50, evaluation: bool = False):
    """Incidents, highest score first. detector = text to look for (e.g. login_flood); day = YYYY-MM-DD."""
    inc = load_incidents()
    inc = inc[(inc["peak_score"] >= min_score) & (inc["alarmed_windows"] >= min_minutes)]
    if detector:
        inc = inc[inc["detectors"].fillna("").str.contains(detector)]
    if day:
        inc = inc[inc["start"].dt.strftime("%Y-%m-%d") == day]
    return as_records(inc.sort_values("peak_score", ascending=False).head(limit), evaluation)


@app.get("/incidents/{incident_id}")
def incident_detail(incident_id: int, evaluation: bool = False):
    """One incident plus its minute-by-minute windows."""
    row = get_incident(incident_id)
    w = load_windows()
    wins = w[(w["source_ip"] == row["source_ip"]) & (w["window"] >= row["start"]) & (w["window"] < row["end"])]
    keep = [c for c in ["window", "n_flows", "n_dst_ports", "n_dst_ips", "n_login_flows", "ens_score", "fired_by"] if c in wins.columns]
    return {"incident": as_records(row.to_frame().T, evaluation)[0], "windows": as_records(wins[keep].sort_values("window"))}


@app.get("/incidents/{incident_id}/flows")
def incident_flows(incident_id: int, limit: int = 100):
    """The flows behind the incident (the evidence), earliest first."""
    row = get_incident(incident_id)
    f = load_flows()
    ev = f[(f["source_ip"] == row["source_ip"]) & (f["timestamp"] >= row["start"]) & (f["timestamp"] < row["end"])]
    return {"total_flows": len(ev), "shown": as_records(ev.sort_values("timestamp").head(limit))}


@app.get("/stats")
def stats(evaluation: bool = False):
    inc = load_incidents()
    out = {"incidents": len(inc), "alarmed_windows": int(inc["alarmed_windows"].sum()),
           "by_detector": inc["detectors"].fillna("").value_counts().to_dict()}
    if evaluation:
        out["share_with_real_attack"] = float(inc["contains_attack"].mean())
        per_attack = RES / "incident_eval_per_attack.csv"
        if per_attack.exists():
            out["per_attack"] = json.loads(pd.read_csv(per_attack).to_json(orient="records"))
    return out
