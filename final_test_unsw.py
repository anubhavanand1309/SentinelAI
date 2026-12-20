"""
final_test_unsw.py  -  frozen-design test of SentinelAI on UNSW-NB15

Applies the finished CIC-IDS2017 design to a dataset it never saw. Settings are frozen
in docs/final_test_plan.md, which must be committed to git BEFORE this is run.

Needs UNSW-NB15/Network-Flows/UNSW_Flow.parquet  (py tools/inspect_unsw.py downloads it)
Run from the SentinelAI folder:   py final_test_unsw.py
Output: results/final_test_unsw_output.txt, results/final_test_unsw_per_class.csv
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier

PATH = Path("UNSW-NB15/Network-Flows/UNSW_Flow.parquet")
OUT_DIR = Path("results")
SEED = 42

# ---------------------------------------------------------------- FROZEN SETTINGS
TARGET_FPR = 0.01
FINAL_Q = 0.999
RULES = {  # name: (feature, sanity floor)
    "login_flood": ("n_login_flows", 10),
    "port_sweep": ("n_low_ports", 10),
    "target_hammering": ("max_same_target", 50),
    "flow_flood": ("n_flows", 100),
    "web_flood": ("n_web_flows", 50),
}
MIN_ALARMED = 2
GAP_MIN = 5
LOGIN_PORTS, WEB_PORTS, DNS_PORT = [21, 22, 23, 3389, 5900], [80, 443, 8080, 8443], 53
BASELINE_SHARE = 0.30
FEATURES = [
    "n_flows", "n_dst_ips", "n_dst_ports", "max_same_target", "max_same_target_share", "flows_per_port",
    "mean_duration", "mean_fwd_pkts", "mean_bwd_pkts", "total_bytes", "share_no_reply", "share_rst",
    "n_login_flows", "n_web_flows", "n_dns_flows", "n_low_ports",
]

lines = []


def say(text=""):
    print(text, flush=True)
    lines.append(str(text))


if not PATH.exists():
    sys.exit(f"Cannot find {PATH}. Run: py tools/inspect_unsw.py")

# ---------------------------------------------------------------- flows -> windows
cols = ["source_ip", "destination_ip", "destination_port", "state", "dur", "sbytes", "dbytes",
        "spkts", "dpkts", "stime", "attack_label", "binary_label"]
df = pd.read_parquet(PATH, columns=cols).dropna(subset=["stime"])
say(f"loaded {len(df):,} flows")
df["window"] = pd.to_datetime(df["stime"].astype("int64"), unit="s").dt.floor("min")
port = df["destination_port"]
df["is_attack"] = df["binary_label"].astype(int) == 1
df["no_reply"] = df["dpkts"] == 0
df["is_rst"] = df["state"].astype(str) == "RST"
df["bytes"] = df["sbytes"] + df["dbytes"]
df["is_login"], df["is_web"], df["is_dns"] = port.isin(LOGIN_PORTS), port.isin(WEB_PORTS), port == DNS_PORT
df["attack_label"] = df["attack_label"].astype(str)

key = ["source_ip", "window"]
agg = df.groupby(key, sort=False, observed=True).agg(
    n_flows=("source_ip", "size"), n_dst_ips=("destination_ip", "nunique"), n_dst_ports=("destination_port", "nunique"),
    mean_duration=("dur", "mean"), mean_fwd_pkts=("spkts", "mean"), mean_bwd_pkts=("dpkts", "mean"),
    total_bytes=("bytes", "sum"), share_no_reply=("no_reply", "mean"), share_rst=("is_rst", "mean"),
    n_attack_flows=("is_attack", "sum"), n_login_flows=("is_login", "sum"), n_web_flows=("is_web", "sum"),
    n_dns_flows=("is_dns", "sum"),
)
per_target = df.groupby(key + ["destination_ip", "destination_port"], sort=False, observed=True).size()
agg["max_same_target"] = per_target.groupby(level=[0, 1], observed=True).max()
agg["max_same_target_share"] = agg["max_same_target"] / agg["n_flows"]
agg["flows_per_port"] = agg["n_flows"] / agg["n_dst_ports"].clip(lower=1)
low = df[df["destination_port"] < 1024]
agg["n_low_ports"] = low.groupby(key, sort=False, observed=True)["destination_port"].nunique()
agg["n_low_ports"] = agg["n_low_ports"].fillna(0)
atk = df[df["is_attack"]]
counts = atk.groupby(key + ["attack_label"], sort=False, observed=True).size().reset_index(name="c")
top = counts.sort_values("c").drop_duplicates(key, keep="last").set_index(key)["attack_label"]
agg["attack_label"] = top
agg["attack_label"] = agg["attack_label"].fillna("normal")
agg["is_attack"] = (agg["n_attack_flows"] > 0).astype(int)
w = agg.reset_index().sort_values("window").reset_index(drop=True)
w[FEATURES] = w[FEATURES].astype("float64")
del df, atk, low, per_target

# ---------------------------------------------------------------- baseline / test split
cut_time = w["window"].iloc[int(len(w) * BASELINE_SHARE)]
is_base = (w["window"] < cut_time).to_numpy()
is_test = ~is_base
is_atk = w["is_attack"].to_numpy() == 1
lab = w["attack_label"].to_numpy()
say(f"windows: {len(w):,}  (attack windows {int(is_atk.sum()):,}, {is_atk.mean():.1%})")
say(f"baseline period: before {cut_time}  ({int(is_base.sum()):,} windows, {int((is_base & is_atk).sum()):,} attack)")
say(f"test period:     from {cut_time}  ({int(is_test.sum()):,} windows, {int((is_test & is_atk).sum()):,} attack)")

# ---------------------------------------------------------------- diagnostics for interpretation
say("\n=== DIAGNOSTICS (read before trusting any result) ===")
src = w.groupby("source_ip").agg(windows=("window", "size"), attack_windows=("is_attack", "sum"))
src["attack_share"] = (src["attack_windows"] / src["windows"]).round(3)
say(f"distinct source IPs: {len(src):,}; sources with at least one attack window: {int((src['attack_windows'] > 0).sum()):,}")
say("busiest sources (windows, attack windows, attack share):")
say(src.sort_values("windows", ascending=False).head(10).to_string())
base_ips = set(w.loc[is_base, "source_ip"])
test_benign = is_test & ~is_atk
unseen = (~w.loc[test_benign, "source_ip"].isin(base_ips)).mean()
say(f"share of test-period benign windows from sources never seen in the baseline period: {unseen:.1%}")
say("median windows features, benign vs attack (test period):")
say(w[is_test].groupby("is_attack")[["n_flows", "n_dst_ports", "n_dst_ips", "total_bytes"]].median().to_string())

# ---------------------------------------------------------------- detectors
base_benign = w[is_base & ~is_atk]
if len(base_benign) < 100:
    sys.exit("Too few benign baseline windows to learn normal from.")
cut = int(len(base_benign) * 0.7)
train, val = base_benign.iloc[:cut], base_benign.iloc[cut:]
if len(train) > 300_000:
    train = train.sample(300_000, random_state=SEED)

iso = IsolationForest(n_estimators=200, random_state=SEED, n_jobs=-1).fit(train[FEATURES])
thr = float(np.quantile(-iso.score_samples(val[FEATURES]), 1 - TARGET_FPR))
if_score = -iso.score_samples(w[FEATURES])
if_alarm = if_score > thr

th = {n: max(float(base_benign[f].quantile(FINAL_Q)), floor) for n, (f, floor) in RULES.items()}
rule_arrays = {n: w[f].to_numpy(dtype=float) > th[n] for n, (f, _) in RULES.items()}
rule_alarm = np.any(np.vstack(list(rule_arrays.values())), axis=0)
say("\nrule thresholds (from baseline normal windows, with frozen floors):")
say(", ".join(f"{n} > {v:.1f}" for n, v in th.items()))

rf_alarm = np.zeros(len(w), dtype=bool)
n_base_attack = int((is_base & is_atk).sum())
if n_base_attack >= 20:
    rf = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=SEED, class_weight="balanced_subsample")
    rf.fit(w.loc[is_base, FEATURES], is_atk[is_base].astype(int))
    rf_alarm[is_test] = rf.predict(w.loc[is_test, FEATURES]) == 1
else:
    say(f"Random Forest skipped: only {n_base_attack} attack windows in the baseline period.")

union = (if_alarm | rf_alarm | rule_alarm) & is_test
detectors = {"isolation": if_alarm & is_test, "random_forest": rf_alarm, "rules": rule_alarm & is_test, "UNION": union}

# ---------------------------------------------------------------- results
say("\n=== EACH DETECTOR AND THE UNION, test period ===")
rows = []
for name, arr in detectors.items():
    y, p = is_atk[is_test], arr[is_test]
    tp, fp, fn = int((p & y).sum()), int((p & ~y).sum()), int((~p & y).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    rows.append({"detector": name, "false_alarms": fp, "false_alarm_rate": f"{p[~y].mean():.2%}",
                 "precision": round(prec, 3), "recall": round(rec, 3),
                 "F1": round(2 * prec * rec / (prec + rec), 3) if prec + rec else 0.0})
say(pd.DataFrame(rows).to_string(index=False))

say("\n=== PER ATTACK CLASS (share of that class's windows flagged) ===")
rows = []
for a in sorted(set(lab[is_test & is_atk])):
    m = (lab == a) & is_test
    row = {"attack": a, "windows": int(m.sum())}
    row.update({n: f"{arr[m].mean():.0%}" for n, arr in detectors.items()})
    rows.append(row)
table = pd.DataFrame(rows)
say(table.to_string(index=False))

# ---------------------------------------------------------------- incidents with persistence
say("\n=== INCIDENTS (union alarms; merge gap 5 min; persistence filter) ===")
al = w[union].copy()
al["date"] = al["window"].dt.strftime("%Y-%m-%d")
al = al.sort_values(["source_ip", "window"])
ips = al["source_ip"].astype(str).to_numpy()
tms = al["window"].to_numpy().astype("datetime64[s]")
new = np.ones(len(al), dtype=bool)
if len(al) > 1:
    new[1:] = (ips[1:] != ips[:-1]) | ((tms[1:] - tms[:-1]) > np.timedelta64(GAP_MIN * 60, "s"))
al["incident"] = np.cumsum(new)
inc = al.groupby("incident").agg(alarmed=("window", "size"), real=("is_attack", "max"))
test_days = max(w.loc[is_test, "window"].dt.strftime("%Y-%m-%d").nunique(), 1)
test_atk = w[is_test & is_atk]
episodes = test_atk.assign(date=test_atk["window"].dt.strftime("%Y-%m-%d")).groupby(["attack_label", "source_ip", "date"]).ngroups
rows = []
for n in (1, MIN_ALARMED):
    keep = inc.index[inc["alarmed"] >= n]
    hit = al[al["incident"].isin(keep) & (al["is_attack"] == 1)]
    kept = inc.loc[keep]
    rows.append({"min_alarmed_minutes": n, "incidents": len(kept), "per_test_day": round(len(kept) / test_days, 1),
                 "contain_real_attack": int(kept["real"].sum()),
                 "share_real": f"{kept['real'].mean():.1%}" if len(kept) else "n/a",
                 "episodes_detected": f"{hit.groupby(['attack_label', 'source_ip', 'date']).ngroups} of {episodes}"})
say(pd.DataFrame(rows).to_string(index=False))
say(f"(test period spans {test_days} calendar day(s))")

say("\nREMINDER: compare these results with the pass criteria in docs/final_test_plan.md, which was fixed in advance.")
OUT_DIR.mkdir(exist_ok=True)
table.to_csv(OUT_DIR / "final_test_unsw_per_class.csv", index=False)
(OUT_DIR / "final_test_unsw_output.txt").write_text("\n".join(lines), encoding="utf-8")
say("saved results/final_test_unsw_output.txt")
