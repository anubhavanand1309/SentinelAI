"""
prepare_data.py  -  Step 2 of SentinelAI

1. Fixes the Timestamp column:
     - parses the three mixed formats (day first)
     - afternoon times were stored in 12-hour form without AM/PM, so any hour
       before 08:00 is really PM and gets 12 hours added
2. VERIFIES the fix against the official CIC-IDS2017 attack schedule
   (each attack's first/last flow, and how many flows fall inside the
   published time window, with a 15 minute margin)
3. Reports data-quality problems: inf, NaN, duplicates, constant columns
   (it only REPORTS them; nothing is dropped yet)
4. Saves data/processed/flows_clean.parquet with a proper `timestamp`
   column and a `day` column, so later steps don't redo the parsing

Run from the SentinelAI folder:   py prepare_data.py
Takes a minute or two. Output is also saved to prepare_data_output.txt
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd

PATH = Path("CIC-IDS2017/Network-Flows/CICIDS_Flow.parquet")
OUT_DIR = Path("data/processed")
OUT_PARQUET = OUT_DIR / "flows_clean.parquet"
OUT_TXT = Path("prepare_data_output.txt")

NOT_FEATURES = ["flow_id", "source_port", "destination_port"]

# Official attack windows (CIC-IDS2017 page): label -> (date, start, end)
SCHEDULE = {
    "FTP-Patator": ("2017-07-04", "09:20", "10:20"),
    "SSH-Patator": ("2017-07-04", "14:00", "15:00"),
    "DoS slowloris": ("2017-07-05", "09:47", "10:10"),
    "DoS Slowhttptest": ("2017-07-05", "10:14", "10:35"),
    "DoS Hulk": ("2017-07-05", "10:43", "11:00"),
    "DoS GoldenEye": ("2017-07-05", "11:10", "11:23"),
    "Heartbleed": ("2017-07-05", "15:12", "15:32"),
    "Web Attack - Brute Force": ("2017-07-06", "09:20", "10:00"),
    "Web Attack - XSS": ("2017-07-06", "10:15", "10:35"),
    "Web Attack - Sql Injection": ("2017-07-06", "10:40", "10:42"),
    "Infiltration": ("2017-07-06", "14:19", "15:45"),
    "Bot": ("2017-07-07", "10:02", "11:02"),
    "PortScan": ("2017-07-07", "13:55", "15:29"),
    "DDoS": ("2017-07-07", "15:56", "16:16"),
}
MARGIN = pd.Timedelta(minutes=15)

lines = []


def say(text=""):
    print(text)
    lines.append(str(text))


if not PATH.exists():
    sys.exit(f"Cannot find {PATH}. Run this from the SentinelAI folder.")

df = pd.read_parquet(PATH)
say(f"loaded {df.shape[0]:,} rows x {df.shape[1]} columns")

# ---------------------------------------------------------------- 1. timestamps
say("\n=== 1. TIMESTAMP FIX ===")
ts = pd.to_datetime(df["Timestamp"].astype(str), format="mixed", dayfirst=True, errors="coerce")
say(f"failed to parse: {int(ts.isna().sum()):,}")
fixed = ts.where(ts.dt.hour >= 8, ts + pd.Timedelta(hours=12))
say("rows per hour of day AFTER the fix (capture should run about 08:00-17:00):")
say(fixed.dt.hour.value_counts().sort_index().to_string())

# ---------------------------------------------------------------- 2. verify
say("\n=== 2. CHECK AGAINST THE OFFICIAL ATTACK SCHEDULE ===")
label = df["attack_label"].astype(str).str.replace("\u2013", "-", regex=False)
say(f"{'attack':<28}{'rows':>9}  {'first flow':<20}{'last flow':<20}{'in window':>10}")
for name, (day, start, end) in SCHEDULE.items():
    mask = label == name
    n = int(mask.sum())
    if n == 0:
        say(f"{name:<28}{0:>9}  (label not found)")
        continue
    t = fixed[mask]
    lo = pd.Timestamp(f"{day} {start}") - MARGIN
    hi = pd.Timestamp(f"{day} {end}") + MARGIN
    inside = t.between(lo, hi).mean()
    say(f"{name:<28}{n:>9}  {str(t.min()):<20}{str(t.max()):<20}{inside:>9.1%}")
say("\n('in window' = share of that attack's flows inside the published time window +/- 15 min)")

# ---------------------------------------------------------------- 3. quality
say("\n=== 3. DATA QUALITY (reported only, nothing dropped) ===")
num_cols = [c for c in df.select_dtypes("number").columns if c not in NOT_FEATURES]
say(f"numeric feature columns: {len(num_cols)}")

float_cols = [c for c in num_cols if pd.api.types.is_float_dtype(df[c])]
inf_counts = {c: int(np.isinf(df[c]).sum()) for c in float_cols}
inf_counts = {c: n for c, n in inf_counts.items() if n}
say(f"\ncolumns containing inf: {len(inf_counts)}")
for c, n in inf_counts.items():
    say(f"  {c}: {n:,}")

nan_counts = df[num_cols].isna().sum()
nan_counts = nan_counts[nan_counts > 0]
say(f"\ncolumns containing NaN: {len(nan_counts)}")
for c, n in nan_counts.items():
    say(f"  {c}: {n:,}")

constant = [c for c in num_cols if df[c].nunique(dropna=True) <= 1]
say(f"\nconstant columns (one value everywhere): {constant if constant else 'none'}")

dups = int(df.duplicated(subset=num_cols + ["attack_label"]).sum())
say(f"\nexact duplicate rows (same features and label): {dups:,} ({dups / len(df):.2%})")

# ---------------------------------------------------------------- 4. save
say("\n=== 4. SAVE ===")
out = df.drop(columns=["Timestamp"])
out["timestamp"] = fixed
out["day"] = fixed.dt.strftime("%Y-%m-%d")
OUT_DIR.mkdir(parents=True, exist_ok=True)
out.to_parquet(OUT_PARQUET)
say(f"saved {OUT_PARQUET}  ({OUT_PARQUET.stat().st_size / 1e6:.0f} MB)")

OUT_TXT.write_text("\n".join(lines), encoding="utf-8")
say(f"(output saved to {OUT_TXT})")
