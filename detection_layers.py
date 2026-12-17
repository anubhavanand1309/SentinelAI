"""
detection_layers.py  -  Step 7 of SentinelAI: three detectors that fail in different places

What the last runs showed:
  - Isolation Forest (unsupervised) catches volume attacks (DoS, DDoS) but is blind
    to brute force: the login-flood feature IS far outside normal, yet it gets
    averaged away among 17 features.
  - Random Forest (supervised) rarely raises a false alarm and catches some web
    attacks the Isolation Forest cannot see, but only knows what it was trained on.
  - A plain threshold on ONE meaningful feature (flows to login ports per minute)
    can catch what the averaging model misses.

So this script builds and evaluates all three, then combines them:

  1. IF     Isolation Forest v2 scores from window_models.py
  2. RF     Random Forest, evaluated LEAVE-ONE-DAY-OUT: each day is scored by a model
            trained on the other days. Most attack types occur on only one day, so
            this approximates "attack family never seen in training". It is not
            chronological (it trains on later days too).
  3. RULES  simple thresholds from MONDAY BENIGN traffic only (no labels used):
            alarm when a feature exceeds its Monday quantile, with a sanity floor
            so a quiet network cannot produce a near-zero threshold.
  4. UNION  alarm if any of the three fires. Each alarm records WHICH detector fired.

It prints a sweep over the rule quantile (so you can see the false-alarm cost of
each rule) and then evaluates the union at FINAL_Q, fixed in advance.

HONESTY NOTE: these detectors and rules were designed after looking at Tue-Fri
results, so the Tue-Fri numbers are optimistic. A trustworthy final number needs
data none of these choices ever saw (for example UNSW-NB15 or CSE-CIC-IDS2018).

Input : data/processed/window_scores.parquet (from window_models.py)
Output: the same file with extra columns (rf_prob, rf_alarm, rule_alarm, fired_by,
        n_detectors, ens_score, ens_alarm), results/detection_layers_output.txt,
        results/detection_layers_per_attack.csv
Run from the SentinelAI folder:   py detection_layers.py
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

SCORES = Path("data/processed/window_scores.parquet")
OUT_DIR = Path("results")
SEED = 42
MONDAY = "2017-07-03"
TEST_DAYS = ["2017-07-04", "2017-07-05", "2017-07-06", "2017-07-07"]

FEATURES = [
    "n_flows", "n_dst_ips", "n_dst_ports", "max_same_target", "max_same_target_share",
    "flows_per_port", "mean_duration", "mean_fwd_pkts", "mean_bwd_pkts", "total_bytes",
    "share_no_reply", "share_syn", "share_rst",
    "n_login_flows", "n_web_flows", "n_dns_flows", "n_low_ports",
]

# rule name -> (feature, sanity floor)
RULES = {
    "login_flood": ("n_login_flows", 10),
    "port_sweep": ("n_low_ports", 10),
    "target_hammering": ("max_same_target", 50),
    "flow_flood": ("n_flows", 100),
    "web_flood": ("n_web_flows", 50),
}
SWEEP_QS = [0.99, 0.995, 0.999]
FINAL_Q = 0.999  # chosen before seeing any rule results

lines = []


def say(text=""):
    print(text, flush=True)
    lines.append(str(text))


if not SCORES.exists():
    sys.exit(f"Cannot find {SCORES}. Run window_models.py first.")

w = pd.read_parquet(SCORES).reset_index(drop=True)
need = FEATURES + ["if_score_v2", "if_alarm_v2", "is_attack", "attack_label", "day"]
missing = [c for c in need if c not in w.columns]
if missing:
    sys.exit(f"window_scores.parquet lacks {missing}. Re-run build_windows.py and window_models.py.")

lab = w["attack_label"].astype(str).to_numpy()
day = w["day"].astype(str).to_numpy()
is_atk = w["is_attack"].to_numpy(dtype=int) == 1
is_test = np.isin(day, TEST_DAYS)
is_mon_benign = (day == MONDAY) & ~is_atk
attacks = sorted(set(lab[is_test & is_atk]))
say(f"{len(w):,} windows; Tue-Fri: {int(is_test.sum()):,} ({int((is_test & is_atk).sum()):,} attack windows)")


def pct(x):
    return f"{x:.1%}"


def attack_table(alarms):
    rows = []
    for a in attacks:
        m = (lab == a) & is_test
        row = {"attack": a, "windows": int(m.sum())}
        for name, arr in alarms.items():
            row[name] = f"{arr[m].mean():.0%}"
        rows.append(row)
    return pd.DataFrame(rows)


def overall(arr):
    y, p = is_atk[is_test], arr[is_test]
    tp = int((p & y).sum())
    fp = int((p & ~y).sum())
    fn = int((~p & y).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return fp, p[~y].mean(), precision, recall, f1


# ------------------------------------------------------------------ rules: sweep
say("\n=== RULES: thresholds from Monday benign windows, swept over the quantile ===")
mon = w[is_mon_benign]


def thresholds(q):
    return {name: max(float(mon[f].quantile(q)), floor) for name, (f, floor) in RULES.items()}


for q in SWEEP_QS:
    th = thresholds(q)
    fired = {name: w[f].to_numpy(dtype=float) > th[name] for name, (f, _) in RULES.items()}
    rows = []
    for name, (f, _) in RULES.items():
        benign_flagged = int(fired[name][is_test & ~is_atk].sum())
        rows.append({"rule": name, "feature": f, "threshold": round(th[name], 1),
                     "benign_windows_flagged": benign_flagged,
                     "false_alarm_rate": f"{fired[name][is_test & ~is_atk].mean():.2%}"})
    say(f"\n-- quantile {q} --")
    say(pd.DataFrame(rows).to_string(index=False))
    say("detection rate per attack (share of its windows the rule flags):")
    say(attack_table(fired).to_string(index=False))

th = thresholds(FINAL_Q)
rule_arrays = {name: w[f].to_numpy(dtype=float) > th[name] for name, (f, _) in RULES.items()}
rule_alarm = np.any(np.vstack(list(rule_arrays.values())), axis=0)

# ------------------------------------------------------------------ RF, leave-one-day-out
say("\n=== RANDOM FOREST, leave-one-day-out (each day scored by a model that never saw it) ===")
rf_prob = np.zeros(len(w))
for d in TEST_DAYS:
    test_mask = day == d
    train_mask = ~test_mask
    rf = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=SEED, class_weight="balanced_subsample")
    rf.fit(w.loc[train_mask, FEATURES], is_atk[train_mask].astype(int))
    rf_prob[test_mask] = rf.predict_proba(w.loc[test_mask, FEATURES])[:, 1]
    say(f"  scored {d} with a model trained on the other {int(train_mask.sum()):,} windows")
rf_alarm = (rf_prob >= 0.5) & is_test

# ------------------------------------------------------------------ combine
if_alarm = w["if_alarm_v2"].to_numpy(dtype=bool)
mon_scores = np.sort(w.loc[is_mon_benign, "if_score_v2"].to_numpy(dtype=float))
if_pct = np.searchsorted(mon_scores, w["if_score_v2"].to_numpy(dtype=float)) / len(mon_scores)

ens_alarm = if_alarm | rf_alarm | rule_alarm
n_detectors = if_alarm.astype(int) + rf_alarm.astype(int) + rule_alarm.astype(int)
ens_score = n_detectors + 0.5 * np.maximum(if_pct, rf_prob)

fired_by = np.full(len(w), "", dtype=object)
for i in np.where(ens_alarm)[0]:
    parts = []
    if if_alarm[i]:
        parts.append("isolation_forest")
    if rf_alarm[i]:
        parts.append("random_forest")
    parts += [f"rule:{n}" for n, a in rule_arrays.items() if a[i]]
    fired_by[i] = ", ".join(parts)

say(f"\n=== EACH DETECTOR AND THE UNION, Tue-Fri (rules at quantile {FINAL_Q}) ===")
detectors = {"isolation": if_alarm, "random_forest": rf_alarm, "rules": rule_alarm, "UNION": ens_alarm}
rows = []
for name, arr in detectors.items():
    fp, fpr, p, r, f1 = overall(arr)
    not_bot = is_test & is_atk & (lab != "Bot")
    rows.append({"detector": name, "false_alarms": fp, "false_alarm_rate": f"{fpr:.2%}",
                 "precision": round(p, 3), "recall": round(r, 3), "recall_without_Bot": round(float(arr[not_bot].mean()), 3),
                 "F1": round(f1, 3)})
say(pd.DataFrame(rows).to_string(index=False))
say("\n(recall is dominated by Bot: about 65% of all attack windows. See the per-attack table.)")

say("\n=== PER-ATTACK DETECTION RATE (share of that attack's windows flagged) ===")
table = attack_table(detectors)
say(table.to_string(index=False))

say("\n=== UNION: alarms per day ===")
rows = []
for d in TEST_DAYS:
    m = day == d
    rows.append({"day": d, "benign_windows": int((m & ~is_atk).sum()),
                 "false_alarms": int((m & ~is_atk & ens_alarm).sum()),
                 "attack_windows": int((m & is_atk).sum()),
                 "attack_alarmed": int((m & is_atk & ens_alarm).sum())})
say(pd.DataFrame(rows).to_string(index=False))

say("\nREMINDER: the detectors and rules were designed after seeing Tue-Fri results.")
say("Treat these numbers as optimistic until they are checked on a dataset never used here.")

# ------------------------------------------------------------------ save
w["rf_prob"] = rf_prob
w["rf_alarm"] = rf_alarm
w["rule_alarm"] = rule_alarm
w["fired_by"] = fired_by
w["n_detectors"] = n_detectors
w["ens_score"] = ens_score
w["ens_alarm"] = ens_alarm
OUT_DIR.mkdir(exist_ok=True)
w.to_parquet(SCORES)
table.to_csv(OUT_DIR / "detection_layers_per_attack.csv", index=False)
(OUT_DIR / "detection_layers_output.txt").write_text("\n".join(lines), encoding="utf-8")
say(f"\nsaved {SCORES} (with ensemble columns) and results/detection_layers_output.txt")
