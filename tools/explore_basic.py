"""
explore_basic.py  -  Step 1 of SentinelAI

Loads ONLY five columns of the CIC-IDS2017 flow data (cheap on memory) and
prints what we need to check before building anything:

  1. shape
  2. label counts (and whether the label names are clean)
  3. whether the timestamps parse, their range, and rows per date
  4. which attack labels appear on which date (compare with the attack
     schedule on the official CIC-IDS2017 page)

Run from the SentinelAI folder:   py explore_basic.py
Results are also saved to explore_basic_output.txt so you can paste them.
"""

import sys
from pathlib import Path

import pandas as pd

PATH = Path("CIC-IDS2017/Network-Flows/CICIDS_Flow.parquet")
COLUMNS = ["Timestamp", "source_ip", "destination_ip", "destination_port", "attack_label"]
OUT_FILE = Path("explore_basic_output.txt")

lines = []


def say(text=""):
    """Print and remember a line so it can be saved to a file."""
    print(text)
    lines.append(str(text))


if not PATH.exists():
    sys.exit(
        f"Cannot find {PATH}.\n"
        "Run this from the SentinelAI folder, and check the path with: dir CIC-IDS2017 -Recurse"
    )

df = pd.read_parquet(PATH, columns=COLUMNS)

# 1. Shape
say("=== 1. SHAPE ===")
say(f"rows: {df.shape[0]:,}   columns: {df.shape[1]}")

# 2. Labels
say("\n=== 2. LABEL COUNTS ===")
labels = df["attack_label"].value_counts()
say(labels.to_string())
say(f"\nnumber of distinct labels: {labels.shape[0]}")
messy = [name for name in labels.index if name != str(name).strip()]
say(f"labels with leading/trailing spaces: {messy if messy else 'none'}")

# 3. Timestamps
say("\n=== 3. TIMESTAMPS ===")
say("first 3 raw timestamp strings:")
say(df["Timestamp"].head(3).to_string(index=False))
# Dates like 03/07/2017 are ambiguous (3 July or 7 March?), so try both readings
# and keep the one that lands inside the capture week (3-7 July 2017).
candidates = {
    "month first (default)": pd.to_datetime(df["Timestamp"], errors="coerce"),
    "day first": pd.to_datetime(df["Timestamp"], errors="coerce", dayfirst=True),
}
ts = None
for name, parsed in candidates.items():
    say(f"{name}: failed={int(parsed.isna().sum()):,}  earliest={parsed.min()}  latest={parsed.max()}")
    in_week = parsed.between("2017-07-03", "2017-07-08").mean()
    say(f"   share of rows inside 3-7 July 2017: {in_week:.1%}")
    if ts is None or in_week > best:
        ts, best, chosen = parsed, in_week, name
say(f"\nusing: {chosen}")
failed = int(ts.isna().sum())
say(f"failed to parse (NaT): {failed:,} of {len(ts):,}")
say(f"earliest: {ts.min()}")
say(f"latest:   {ts.max()}")
say("\nrows per date:")
say(ts.dt.date.value_counts().sort_index().to_string())

# 4. Which labels on which date
say("\n=== 4. LABELS PER DATE (rows) ===")
table = pd.crosstab(ts.dt.date, df["attack_label"])
say(table.T.to_string())

OUT_FILE.write_text("\n".join(lines), encoding="utf-8")
say(f"\n(saved to {OUT_FILE})")
