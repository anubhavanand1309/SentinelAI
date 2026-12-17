"""
build_incidents.py  -  Step 6 of SentinelAI: the forensic layer

Turns alarms into something an analyst can investigate:

  1. GROUP    alarmed windows from the same source IP, no more than GAP_MIN minutes
              apart, become ONE incident
  2. EXPLAIN  for each incident, which behaviours were far outside normal
              (compared with the Monday benign profile)
  3. EVIDENCE every incident points at the exact flows behind it (flow_id range,
              top targets), so no claim in the report is unsupported
  4. EVALUATE ground-truth labels are used ONLY here, to measure how well the
              incidents match the real attacks. They are never shown to the model.

The alarms come from the Isolation Forest, which is unsupervised and was trained
only on Monday benign traffic, so scoring Tue-Fri involves no label leakage.
The explanations are template based. There is no language model here, so nothing
can be invented.

Inputs : data/processed/window_scores.parquet, results/benign_profile.csv,
         data/processed/flows_clean.parquet
Outputs: results/incidents.csv, results/timeline_report.md, results/incident_eval.txt
Run from the SentinelAI folder:   py build_incidents.py
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd

SCORES = Path("data/processed/window_scores.parquet")
PROFILE = Path("results/benign_profile.csv")
FLOWS = Path("data/processed/flows_clean.parquet")
OUT_DIR = Path("results")

MONDAY = "2017-07-03"
GAP_MIN = 5  # alarms from one source more than this many minutes apart = separate incidents
TOP_N = 10  # incidents written up in the report
MIN_ALARMED = 2  # the report skips incidents shorter than this many alarmed minutes (incidents.csv keeps all)

FEATURE_TEXT = {
    "n_flows": "opened {v:,.0f} flows in one minute",
    "n_dst_ips": "contacted {v:,.0f} different hosts",
    "n_dst_ports": "touched {v:,.0f} different destination ports",
    "max_same_target": "hit a single host and port {v:,.0f} times",
    "max_same_target_share": "sent {v:.0%} of its flows to one host and port",
    "flows_per_port": "averaged {v:,.1f} flows per destination port",
    "mean_duration": "had an average flow length of {s:,.2f} s",
    "mean_fwd_pkts": "sent {v:,.1f} packets per flow on average",
    "mean_bwd_pkts": "received {v:,.1f} reply packets per flow on average",
    "total_bytes": "moved {v:,.0f} bytes",
    "share_no_reply": "got no reply on {v:.0%} of its flows",
    "share_syn": "set the SYN flag on {v:.0%} of its flows",
    "share_rst": "set the RST flag on {v:.0%} of its flows",
    "n_login_flows": "opened {v:,.0f} flows to remote-login ports (FTP, SSH, Telnet, RDP, VNC)",
    "n_web_flows": "opened {v:,.0f} flows to web ports (80, 443, 8080, 8443)",
    "n_dns_flows": "opened {v:,.0f} DNS flows",
    "n_low_ports": "touched {v:,.0f} different well-known ports (below 1024)",
}

lines = []


def say(text=""):
    print(text, flush=True)
    lines.append(str(text))


for p in (SCORES, PROFILE, FLOWS):
    if not p.exists():
        sys.exit(f"Cannot find {p}. Run the earlier steps first (see run_all.bat).")

w = pd.read_parquet(SCORES)
if "ens_alarm" in w.columns:  # layered detection (detection_layers.py)
    w["alarm"] = w["ens_alarm"].astype(bool)
    w["score"] = w["ens_score"]
else:  # Isolation Forest only
    w["alarm"] = w["alarm"].astype(bool)
    w["score"] = w["if_score"]
    w["fired_by"] = "isolation_forest"
profile = pd.read_csv(PROFILE, index_col=0)
features = list(profile.index)

# ------------------------------------------------------------------ 1. group alarms
w = w[w["day"] != MONDAY]  # Monday has no attacks and was used to set the threshold
alarms = w[w["alarm"]].sort_values(["source_ip", "window"]).copy()
say(f"alarmed windows (Tue-Fri): {len(alarms):,} of {len(w):,}")

# plain NumPy arrays, so this works whatever dtypes pandas gave the columns
ips = alarms["source_ip"].astype(str).to_numpy()
times = alarms["window"].to_numpy().astype("datetime64[s]")
is_new = np.ones(len(alarms), dtype=bool)
is_new[1:] = (ips[1:] != ips[:-1]) | ((times[1:] - times[:-1]) > np.timedelta64(GAP_MIN * 60, "s"))
alarms["incident_id"] = np.cumsum(is_new)

inc = alarms.groupby("incident_id").agg(
    source_ip=("source_ip", "first"),
    start=("window", "min"),
    last_window=("window", "max"),
    alarmed_windows=("window", "size"),
    flows=("n_flows", "sum"),
    peak_score=("score", "max"),
    attack_windows=("is_attack", "sum"),
    detectors=("fired_by", lambda x: ", ".join(sorted({d for v in x for d in str(v).split(", ") if d}))),
)
inc["end"] = inc["last_window"] + pd.Timedelta(minutes=1)
inc["duration_min"] = ((inc["end"] - inc["start"]).dt.total_seconds() / 60).round(1)
inc["contains_attack"] = inc["attack_windows"] > 0
inc = inc.sort_values("peak_score", ascending=False)
say(f"incidents: {len(inc):,}")

# ------------------------------------------------------------------ 2. evaluation
say("\n=== EVALUATION AGAINST GROUND TRUTH ===")
say(f"incidents that contain at least one real attack window: {int(inc['contains_attack'].sum()):,} of {len(inc):,} "
    f"({inc['contains_attack'].mean():.1%})")
fp = inc[~inc["contains_attack"]]
say(f"false-alarm incidents: {len(fp):,}")
say("false-alarm incidents per day:")
say(fp.groupby(fp["start"].dt.strftime("%Y-%m-%d")).size().to_string())

say("\nprecision of the top-ranked incidents (ranked by detector score: detectors agreeing first, then strength):")
for k in (10, 25, 50, 100):
    top_k = inc.head(k)
    say(f"  top {k:>3}: {int(top_k['contains_attack'].sum())} contain a real attack ({top_k['contains_attack'].mean():.0%})")
say("\nincidents by which detectors fired (how often do they contain a real attack?):")
by_det = inc.groupby("detectors").agg(incidents=("contains_attack", "size"), with_attack=("contains_attack", "sum"))
by_det["share_real"] = (by_det["with_attack"] / by_det["incidents"]).map("{:.0%}".format)
say(by_det.sort_values("incidents", ascending=False).head(15).to_string())
say("\nsource IPs behind the most false-alarm incidents (a few busy hosts may cause most of them):")
say(fp["source_ip"].value_counts().head(10).to_string())

atk = w[w["is_attack"] == 1]
episodes = atk.groupby(["attack_label", "source_ip", "day"]).agg(
    first_attack_window=("window", "min"), attack_windows=("window", "size")
).reset_index()


def episode_result(row):
    sel = w[
        (w["source_ip"] == row["source_ip"]) & (w["day"] == row["day"]) & (w["is_attack"] == 1)
        & (w["attack_label"] == row["attack_label"])
    ]
    hit = sel[sel["alarm"]]
    return pd.Series(
        {
            "alarmed_windows": len(hit),
            "delay_min": (hit["window"].min() - row["first_attack_window"]).total_seconds() / 60 if len(hit) else np.nan,
        }
    )


episodes = pd.concat([episodes, episodes.apply(episode_result, axis=1)], axis=1)
episodes["detected"] = episodes["alarmed_windows"] > 0
summary = episodes.groupby("attack_label").agg(
    episodes=("detected", "size"),
    detected=("detected", "sum"),
    attack_windows=("attack_windows", "sum"),
    alarmed_windows=("alarmed_windows", "sum"),
    median_delay_min=("delay_min", "median"),
)
summary["window_recall"] = (summary["alarmed_windows"] / summary["attack_windows"]).map("{:.0%}".format)
say("\nper attack type  (episode = one attacker IP running one attack on one day;")
say("detected = at least one of its windows raised an alarm; delay = minutes from the")
say("first attack window to the first alarm)")
say(summary.to_string())

say("\n=== WOULD REQUIRING PERSISTENCE HELP? (keep only incidents with at least N alarmed minutes) ===")
rows = []
for n in (1, 2, 3, 5):
    keep_ids = inc.index[inc["alarmed_windows"] >= n]
    kept = inc.loc[keep_ids]
    hit = alarms[alarms["incident_id"].isin(keep_ids) & (alarms["is_attack"] == 1)]
    rows.append({
        "min_alarmed_minutes": n,
        "incidents": len(kept),
        "per_day": round(len(kept) / 4),
        "with_real_attack": int(kept["contains_attack"].sum()),
        "share_real": f"{kept['contains_attack'].mean():.1%}" if len(kept) else "n/a",
        "episodes_detected": f"{hit.groupby(['attack_label', 'source_ip', 'day']).ngroups} of {len(episodes)}",
    })
say(pd.DataFrame(rows).to_string(index=False))

# ------------------------------------------------------------------ 3. report
say("\nwriting the timeline report (loading flows for evidence)...")
flows = pd.read_parquet(
    FLOWS, columns=["flow_id", "source_ip", "destination_ip", "destination_port", "timestamp", "attack_label"]
)
flows["attack_label"] = flows["attack_label"].astype(str).str.replace("\u2013", "-", regex=False)
report_inc = inc[inc["alarmed_windows"] >= MIN_ALARMED]
top_ips = set(report_inc.head(TOP_N)["source_ip"])
flows = flows[flows["source_ip"].isin(top_ips)]

md = ["# SentinelAI incident report", ""]
md.append("Alarms come from up to three detectors (an Isolation Forest trained only on Monday benign traffic, a Random Forest scored leave-one-day-out, and threshold rules); each incident lists which fired. "
          f"Alarmed windows from one source IP less than {GAP_MIN} minutes apart are merged into one incident. "
          f"Incidents with fewer than {MIN_ALARMED} alarmed minutes are left out of this report. The {TOP_N} highest-scoring of the rest are written up below.")
md.append("")
md.append("Every statement in an incident is computed from the flows listed as evidence. "
          "The *ground truth* line is for evaluating the system only and was never visible to the model.")
md.append("")

for rank, (iid, row) in enumerate(report_inc.head(TOP_N).iterrows(), start=1):
    wins = w[(w["source_ip"] == row["source_ip"]) & (w["window"] >= row["start"]) & (w["window"] < row["end"])]
    peak = wins.loc[wins["score"].idxmax()]

    reasons = []
    ranked = []
    for f in features:
        med, p99 = profile.loc[f, "median"], profile.loc[f, "p99"]
        value = peak[f]
        spread = max(abs(p99 - med), 1e-9)
        ranked.append(((value - med) / spread, f, value, med, p99))
    for rel, f, value, med, p99 in sorted(ranked, reverse=True)[:3]:
        if value > p99:
            sentence = FEATURE_TEXT[f].format(v=value, s=value / 1e6)
            reasons.append(f"- {sentence} (normal: median {med:,.2f}, 99th percentile {p99:,.2f})")
    if not reasons:
        reasons.append("- no single behaviour is outside the normal range; the combination of features was unusual")

    fl = flows[
        (flows["source_ip"] == row["source_ip"]) & (flows["timestamp"] >= row["start"]) & (flows["timestamp"] < row["end"])
    ]
    targets = fl.groupby(["destination_ip", "destination_port"]).size().sort_values(ascending=False).head(3)
    truth = fl["attack_label"].value_counts().head(4)

    md.append(f"## Incident {rank}: {row['source_ip']}")
    md.append(f"- **When:** {row['start']:%Y-%m-%d %H:%M} to {row['end']:%H:%M}  ({row['duration_min']:g} min)")
    md.append(f"- **Size:** {int(row['alarmed_windows'])} alarmed minute(s), {int(row['flows']):,} flows, peak detector score {row['peak_score']:.3f}")
    md.append(f"- **Detected by:** {row['detectors']}")
    md.append("- **Why it was flagged** (peak minute, compared with normal Monday behaviour):")
    md.extend("  " + r for r in reasons)
    if len(targets):
        md.append("- **Most targeted:** " + "; ".join(f"{ip}:{int(port)} ({n:,} flows)" for (ip, port), n in targets.items()))
    if len(fl):
        md.append(f"- **Evidence:** {len(fl):,} flows, flow_id {int(fl['flow_id'].min())} to {int(fl['flow_id'].max())} "
                  f"(sample: {', '.join(str(int(x)) for x in fl['flow_id'].head(5))})")
    md.append("- **Ground truth (evaluation only):** " + (", ".join(f"{k}: {v:,} flows" for k, v in truth.items()) or "n/a"))
    md.append("")
    md.append("| minute | flows | distinct ports | distinct hosts | detector score | alarm |")
    md.append("|---|---|---|---|---|---|")
    for _, x in wins.sort_values("window").head(12).iterrows():
        md.append(f"| {x['window']:%H:%M} | {int(x['n_flows']):,} | {int(x['n_dst_ports'])} | {int(x['n_dst_ips'])} | "
                  f"{x['score']:.3f} | {'yes' if x['alarm'] else 'no'} |")
    md.append("")

OUT_DIR.mkdir(exist_ok=True)
(OUT_DIR / "timeline_report.md").write_text("\n".join(md), encoding="utf-8")
inc.reset_index().to_csv(OUT_DIR / "incidents.csv", index=False)
summary.to_csv(OUT_DIR / "incident_eval_per_attack.csv")
(OUT_DIR / "incident_eval.txt").write_text("\n".join(lines), encoding="utf-8")
say(f"\nsaved results/timeline_report.md, results/incidents.csv, results/incident_eval.txt")
