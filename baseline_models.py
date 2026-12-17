"""
baseline_models.py  -  Step 3 of SentinelAI: the first honest baseline

Question: how well do we detect attacks the model was NOT trained on?

Experiment (all splits are by DAY, never random):
  A. Isolation Forest (unsupervised). Trained ONLY on Monday benign traffic.
     Its alarm threshold is set on held-out Monday benign traffic so that
     about 1% of normal flows raise an alarm. Tested on Tue-Fri.
  B. Random Forest (supervised). Trained on Tue+Wed (benign + the attacks of
     those days). Tested on Thu+Fri, where most attack types are NEW to it.
  C. For contrast: the same Random Forest on a RANDOM split. This is the
     "99% accuracy" number most student projects report. It is not honest
     for a detector that will meet new attacks.

Needs data/processed/flows_clean.parquet  (from prepare_data.py)
Run from the SentinelAI folder:   py baseline_models.py
Takes roughly 5-20 minutes. Output: results/baseline_output.txt and
results/per_attack_recall.csv
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

PATH = Path("data/processed/flows_clean.parquet")
OUT_DIR = Path("results")
SEED = 42

MONDAY = "2017-07-03"
TRAIN_RF_DAYS = ["2017-07-04", "2017-07-05"]  # Tue, Wed
TEST_RF_DAYS = ["2017-07-06", "2017-07-07"]  # Thu, Fri
TEST_IF_DAYS = ["2017-07-04", "2017-07-05", "2017-07-06", "2017-07-07"]

IF_TRAIN_ROWS = 300_000  # cap for speed
RF_BENIGN_ROWS = 300_000  # benign rows used to train the Random Forest
RANDOM_SPLIT_ROWS = 600_000
TARGET_FPR = 0.01

lines = []


def say(text=""):
    print(text, flush=True)
    lines.append(str(text))


if not PATH.exists():
    sys.exit(f"Cannot find {PATH}. Run prepare_data.py first, from the SentinelAI folder.")

# ------------------------------------------------------------------ load
names = pq.read_schema(PATH).names
skip = {"source_ip", "destination_ip", "protocol"}
df = pd.read_parquet(PATH, columns=[c for c in names if c not in skip])
df["attack_label"] = df["attack_label"].astype(str).str.replace("\u2013", "-", regex=False)
say(f"loaded {len(df):,} rows")

# ------------------------------------------------------------------ clean
say("\n=== CLEANING ===")
non_features = {"flow_id", "source_port", "timestamp", "day", "attack_label"}
feature_cols = [c for c in df.select_dtypes("number").columns if c not in non_features]
say(f"candidate feature columns: {len(feature_cols)}  (source_port and flow_id excluded)")

rare = ["Heartbleed", "Infiltration", "Web Attack - Sql Injection"]
before = df["attack_label"].value_counts()

df[feature_cols] = df[feature_cols].replace([np.inf, -np.inf], np.nan)
n0 = len(df)
df = df.dropna(subset=feature_cols)
say(f"dropped rows with inf/NaN: {n0 - len(df):,}")
n1 = len(df)
df = df.drop_duplicates(subset=feature_cols + ["attack_label"])
say(f"dropped exact duplicate rows: {n1 - len(df):,}")

after = df["attack_label"].value_counts()
say("\nflows per class, before -> after removing duplicates:")
for name in before.index:
    b, a = int(before[name]), int(after.get(name, 0))
    say(f"  {name:<28}{b:>10,} -> {a:>10,}   ({a / b:.0%} kept)")

df = df.sort_values("timestamp").reset_index(drop=True)
df[feature_cols] = df[feature_cols].astype("float32")
df["is_attack"] = (df["attack_label"] != "BENIGN").astype(int)

# ------------------------------------------------------------------ A. Isolation Forest
say("\n=== A. ISOLATION FOREST (trained on Monday benign only) ===")
monday = df[(df["day"] == MONDAY) & (df["is_attack"] == 0)]
cut = int(len(monday) * 0.7)  # first 70% of Monday trains, last 30% sets the threshold
mon_train = monday.iloc[:cut]
mon_val = monday.iloc[cut:]
if len(mon_train) > IF_TRAIN_ROWS:
    mon_train = mon_train.sample(IF_TRAIN_ROWS, random_state=SEED)
say(f"train rows: {len(mon_train):,}   threshold-setting rows: {len(mon_val):,}")

# drop columns that are constant on the training data (they carry no information)
feature_cols = [c for c in feature_cols if mon_train[c].nunique() > 1]
say(f"feature columns after dropping constants: {len(feature_cols)}")

iso = IsolationForest(n_estimators=200, random_state=SEED, n_jobs=-1)
iso.fit(mon_train[feature_cols])


def anomaly_score(frame):
    return -iso.score_samples(frame[feature_cols])  # higher = more anomalous


threshold = np.quantile(anomaly_score(mon_val), 1 - TARGET_FPR)
say(f"alarm threshold = 99th percentile of Monday validation scores ({threshold:.4f})")

test_if = df[df["day"].isin(TEST_IF_DAYS)].copy()
test_if["if_alarm"] = anomaly_score(test_if) > threshold

benign = test_if[test_if["is_attack"] == 0]
say(f"\nfalse-alarm rate on Tue-Fri BENIGN traffic: {benign['if_alarm'].mean():.2%}")
say("(we aimed for 1% on Monday; a higher number here means normal behaviour drifted)")
overall = test_if
say(
    f"overall on Tue-Fri:  precision {precision_score(overall['is_attack'], overall['if_alarm'], zero_division=0):.3f}   "
    f"recall {recall_score(overall['is_attack'], overall['if_alarm']):.3f}"
)

# ------------------------------------------------------------------ B. Random Forest, time split
say("\n=== B. RANDOM FOREST (trained Tue+Wed, tested Thu+Fri) ===")
train_rf = df[df["day"].isin(TRAIN_RF_DAYS)]
benign_tr = train_rf[train_rf["is_attack"] == 0]
attack_tr = train_rf[train_rf["is_attack"] == 1]
if len(benign_tr) > RF_BENIGN_ROWS:
    benign_tr = benign_tr.sample(RF_BENIGN_ROWS, random_state=SEED)
train_rf = pd.concat([benign_tr, attack_tr])
say(f"train rows: {len(train_rf):,}  (attacks: {len(attack_tr):,}, benign sample: {len(benign_tr):,})")

rf = RandomForestClassifier(
    n_estimators=100, n_jobs=-1, random_state=SEED, class_weight="balanced_subsample"
)
rf.fit(train_rf[feature_cols], train_rf["is_attack"])

test_rf = df[df["day"].isin(TEST_RF_DAYS)].copy()
test_rf["rf_alarm"] = rf.predict(test_rf[feature_cols]) == 1
test_rf["if_alarm"] = anomaly_score(test_rf) > threshold

for name, col in [("Random Forest", "rf_alarm"), ("Isolation Forest", "if_alarm")]:
    b = test_rf[test_rf["is_attack"] == 0]
    say(
        f"{name:<16} on Thu+Fri:  false-alarm rate {b[col].mean():.2%}   "
        f"precision {precision_score(test_rf['is_attack'], test_rf[col], zero_division=0):.3f}   "
        f"recall {recall_score(test_rf['is_attack'], test_rf[col]):.3f}   "
        f"F1 {f1_score(test_rf['is_attack'], test_rf[col], zero_division=0):.3f}"
    )

# ------------------------------------------------------------------ C. random split contrast
say("\n=== C. SAME RANDOM FOREST ON A RANDOM SPLIT (the misleading number) ===")
sample = df.sample(min(RANDOM_SPLIT_ROWS, len(df)), random_state=SEED)
Xtr, Xte, ytr, yte = train_test_split(
    sample[feature_cols], sample["is_attack"], test_size=0.3, random_state=SEED, stratify=sample["is_attack"]
)
rf_random = RandomForestClassifier(
    n_estimators=100, n_jobs=-1, random_state=SEED, class_weight="balanced_subsample"
)
rf_random.fit(Xtr, ytr)
pred = rf_random.predict(Xte)
say(
    f"random split:  precision {precision_score(yte, pred, zero_division=0):.3f}   "
    f"recall {recall_score(yte, pred):.3f}   F1 {f1_score(yte, pred, zero_division=0):.3f}"
)
say("Compare this F1 with section B. Any gap between them comes from attacks the model has not seen.")

# ------------------------------------------------------------------ per-attack table
say("\n=== PER-ATTACK DETECTION RATE (share of that attack's flows that raised an alarm) ===")
rows = []
for attack in sorted(test_if.loc[test_if["is_attack"] == 1, "attack_label"].unique()):
    sub_if = test_if[test_if["attack_label"] == attack]
    rec_if = sub_if["if_alarm"].mean()
    sub_rf = test_rf[test_rf["attack_label"] == attack]
    if len(sub_rf) > 0:
        rec_rf = f"{sub_rf['rf_alarm'].mean():.1%}"
    else:
        rec_rf = "(attack seen in RF training)"
    rows.append(
        {
            "attack": attack,
            "flows": len(sub_if),
            "isolation_forest": f"{rec_if:.1%}",
            "random_forest": rec_rf,
        }
    )
table = pd.DataFrame(rows)
say(table.to_string(index=False))
say("\nWarning: attacks with only a few dozen flows (Heartbleed, Infiltration, SQL Injection)")
say("give very unreliable percentages. Report them with the flow count, never as a headline.")

OUT_DIR.mkdir(exist_ok=True)
table.to_csv(OUT_DIR / "per_attack_recall.csv", index=False)
(OUT_DIR / "baseline_output.txt").write_text("\n".join(lines), encoding="utf-8")
say(f"\nsaved to {OUT_DIR}/")
