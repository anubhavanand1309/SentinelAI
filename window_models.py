"""
window_models.py  -  Step 5 of SentinelAI: detection on behaviour windows

Honest day-based experiment on windows (one row per source IP per minute):

  A. Isolation Forest, trained ONLY on Monday benign windows. The alarm threshold
     is set on held-out Monday windows so about 1% of normal windows alarm.
     Tested on Tue-Fri. Run TWICE, to measure what the new features add:
        v1 = the original 13 behaviour features
        v2 = v1 + service-aware features (flows to login ports, web ports, DNS,
             number of distinct well-known ports)
  B. Random Forest (v2 features), trained on Tue+Wed windows, tested on Thu+Fri.
  C. The same Random Forest on a random split (the misleading number).

Saves:
  data/processed/window_scores.parquet  every window with v1 and v2 scores;
                                        if_score / if_alarm = the v2 versions
  results/benign_profile.csv            what "normal" looks like (Monday windows)
  results/window_output.txt, window_per_attack.csv, rf_feature_importance.csv

Input : data/processed/windows.parquet   (from build_windows.py)
Run from the SentinelAI folder:   py window_models.py
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

IN_PATH = Path("data/processed/windows.parquet")
SCORES_PATH = Path("data/processed/window_scores.parquet")
OUT_DIR = Path("results")
SEED = 42
TARGET_FPR = 0.01

MONDAY = "2017-07-03"
TRAIN_RF_DAYS = ["2017-07-04", "2017-07-05"]
TEST_RF_DAYS = ["2017-07-06", "2017-07-07"]
TEST_IF_DAYS = ["2017-07-04", "2017-07-05", "2017-07-06", "2017-07-07"]

FEATURES_V1 = [
    "n_flows", "n_dst_ips", "n_dst_ports", "max_same_target", "max_same_target_share",
    "flows_per_port", "mean_duration", "mean_fwd_pkts", "mean_bwd_pkts", "total_bytes",
    "share_no_reply", "share_syn", "share_rst",
]
EXTRA = ["n_login_flows", "n_web_flows", "n_dns_flows", "n_low_ports"]
FEATURES = FEATURES_V1 + EXTRA  # v2

lines = []


def say(text=""):
    print(text, flush=True)
    lines.append(str(text))


def metrics(y, pred):
    return (
        precision_score(y, pred, zero_division=0),
        recall_score(y, pred, zero_division=0),
        f1_score(y, pred, zero_division=0),
    )


if not IN_PATH.exists():
    sys.exit(f"Cannot find {IN_PATH}. Run build_windows.py first, from the SentinelAI folder.")

w = pd.read_parquet(IN_PATH).sort_values("window").reset_index(drop=True)
missing = [c for c in FEATURES if c not in w.columns]
if missing:
    sys.exit(f"windows.parquet lacks {missing}. Re-run build_windows.py (the new version).")
w[FEATURES] = w[FEATURES].astype("float64")
say(f"loaded {len(w):,} windows ({int(w['is_attack'].sum()):,} contain attack flows)")

monday = w[(w["day"] == MONDAY) & (w["is_attack"] == 0)]
cut = int(len(monday) * 0.7)
train, val = monday.iloc[:cut], monday.iloc[cut:]
if len(train) > 300_000:
    train = train.sample(300_000, random_state=SEED)
say(f"Monday benign windows: train {len(train):,}, threshold-setting {len(val):,}")

# ------------------------------------------------------------------ A. Isolation Forest, v1 and v2
test_if = None
for tag, feats in [("v1", FEATURES_V1), ("v2", FEATURES)]:
    say(f"\n=== A. ISOLATION FOREST, {tag} ({len(feats)} features), trained on Monday benign windows only ===")
    iso = IsolationForest(n_estimators=200, random_state=SEED, n_jobs=-1)
    iso.fit(train[feats])
    threshold = float(np.quantile(-iso.score_samples(val[feats]), 1 - TARGET_FPR))
    w[f"if_score_{tag}"] = -iso.score_samples(w[feats])
    w[f"if_alarm_{tag}"] = w[f"if_score_{tag}"] > threshold
    say(f"alarm threshold = 99th percentile of Monday validation scores ({threshold:.4f})")

    t = w[w["day"].isin(TEST_IF_DAYS)]
    benign = t[t["is_attack"] == 0]
    p, r, f = metrics(t["is_attack"], t[f"if_alarm_{tag}"])
    say(f"false-alarm rate on Tue-Fri benign windows: {benign[f'if_alarm_{tag}'].mean():.2%}")
    say(f"overall on Tue-Fri windows:  precision {p:.3f}   recall {r:.3f}   F1 {f:.3f}")

    say("alarms per day:")
    rows = []
    for day, g in t.groupby("day"):
        rows.append(
            {
                "day": day,
                "benign_windows": int((g["is_attack"] == 0).sum()),
                "false_alarms": int(((g["is_attack"] == 0) & g[f"if_alarm_{tag}"]).sum()),
                "attack_windows": int((g["is_attack"] == 1).sum()),
                "attack_alarmed": int(((g["is_attack"] == 1) & g[f"if_alarm_{tag}"]).sum()),
            }
        )
    say(pd.DataFrame(rows).to_string(index=False))

# downstream steps (incidents, diagnosis) use the v2 scores
w["if_score"] = w["if_score_v2"]
w["if_alarm"] = w["if_alarm_v2"]
test_if = w[w["day"].isin(TEST_IF_DAYS)]

# ------------------------------------------------------------------ B. Random Forest, time split (v2)
say("\n=== B. RANDOM FOREST (v2 features; trained Tue+Wed windows, tested Thu+Fri) ===")
train_rf = w[w["day"].isin(TRAIN_RF_DAYS)]
if len(train_rf) > 400_000:
    train_rf = train_rf.sample(400_000, random_state=SEED)
say(f"train windows: {len(train_rf):,} (attack windows: {int(train_rf['is_attack'].sum()):,})")

rf = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=SEED, class_weight="balanced_subsample")
rf.fit(train_rf[FEATURES], train_rf["is_attack"])

test_rf = w[w["day"].isin(TEST_RF_DAYS)].copy()
test_rf["rf_alarm"] = rf.predict(test_rf[FEATURES]) == 1

for name, col in [("Random Forest", "rf_alarm"), ("Isolation v1", "if_alarm_v1"), ("Isolation v2", "if_alarm_v2")]:
    b = test_rf[test_rf["is_attack"] == 0]
    p, r, f = metrics(test_rf["is_attack"], test_rf[col])
    say(
        f"{name:<14} on Thu+Fri:  false-alarm rate {b[col].mean():.2%}   "
        f"precision {p:.3f}   recall {r:.3f}   F1 {f:.3f}"
    )

# ------------------------------------------------------------------ C. random split
say("\n=== C. SAME RANDOM FOREST ON A RANDOM SPLIT (the misleading number) ===")
Xtr, Xte, ytr, yte = train_test_split(
    w[FEATURES], w["is_attack"], test_size=0.3, random_state=SEED, stratify=w["is_attack"]
)
rf_random = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=SEED, class_weight="balanced_subsample")
rf_random.fit(Xtr, ytr)
p, r, f = metrics(yte, rf_random.predict(Xte))
say(f"random split:  precision {p:.3f}   recall {r:.3f}   F1 {f:.3f}")

# ------------------------------------------------------------------ per attack
say("\n=== PER-ATTACK DETECTION RATE (share of that attack's WINDOWS that raised an alarm) ===")
rows = []
for attack in sorted(test_if.loc[test_if["is_attack"] == 1, "attack_label"].unique()):
    sub = test_if[test_if["attack_label"] == attack]
    sub_rf = test_rf[test_rf["attack_label"] == attack]
    rows.append(
        {
            "attack": attack,
            "windows": len(sub),
            "isolation_v1": f"{sub['if_alarm_v1'].mean():.1%}",
            "isolation_v2": f"{sub['if_alarm_v2'].mean():.1%}",
            "random_forest": f"{sub_rf['rf_alarm'].mean():.1%}" if len(sub_rf) else "(seen in RF training)",
        }
    )
table = pd.DataFrame(rows)
say(table.to_string(index=False))
say("\nA window is one source IP for one minute, so these counts are MINUTES of attack,")
say("not flows. Small counts mean unstable percentages: always quote them with the count.")

say("\n=== RANDOM FOREST: MOST USED FEATURES ===")
imp = pd.Series(rf.feature_importances_, index=FEATURES).sort_values(ascending=False)
say(imp.head(10).round(3).to_string())

# ------------------------------------------------------------------ save
OUT_DIR.mkdir(exist_ok=True)
profile = monday[FEATURES].describe(percentiles=[0.25, 0.5, 0.75, 0.99]).T
profile = profile[["25%", "50%", "75%", "99%"]].rename(columns={"25%": "q25", "50%": "median", "75%": "q75", "99%": "p99"})
profile.to_csv(OUT_DIR / "benign_profile.csv")
imp.to_csv(OUT_DIR / "rf_feature_importance.csv", header=["importance"])
table.to_csv(OUT_DIR / "window_per_attack.csv", index=False)
w.to_parquet(SCORES_PATH)
(OUT_DIR / "window_output.txt").write_text("\n".join(lines), encoding="utf-8")
say(f"\nsaved to {OUT_DIR}/ and {SCORES_PATH}")
