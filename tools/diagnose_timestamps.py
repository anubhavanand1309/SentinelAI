"""
diagnose_timestamps.py  -  find out why most Timestamp strings failed to parse

Prints:
  1. the different "shapes" the timestamp strings come in (digits shown as 9),
     with a few real examples of each
  2. a parse that accepts mixed formats (day first)
  3. rows per date, and rows per hour for each date. The hour table shows
     whether afternoon times were stored in 12-hour form without AM/PM
  4. which attack labels land on which date

Run from the SentinelAI folder:   py diagnose_timestamps.py
Results are also saved to diagnose_timestamps_output.txt
"""

import sys
from pathlib import Path

import pandas as pd

PATH = Path("CIC-IDS2017/Network-Flows/CICIDS_Flow.parquet")
OUT_FILE = Path("diagnose_timestamps_output.txt")

lines = []


def say(text=""):
    print(text)
    lines.append(str(text))


if not PATH.exists():
    sys.exit(f"Cannot find {PATH}. Run this from the SentinelAI folder.")

df = pd.read_parquet(PATH, columns=["Timestamp", "attack_label"])
raw = df["Timestamp"].astype(str)

# 1. What do the strings look like?
say("=== 1. TIMESTAMP SHAPES (digits replaced by 9) ===")
shape = raw.str.replace(r"\d", "9", regex=True)
counts = shape.value_counts()
say(counts.head(15).to_string())
say(f"\ndistinct shapes: {counts.shape[0]}")
say("\nexamples of each of the top shapes:")
for s in counts.head(8).index:
    examples = raw[shape == s].drop_duplicates().head(3).tolist()
    say(f"  {s!r}: {examples}")

# 2. Parse mixed formats, day first
say("\n=== 2. MIXED-FORMAT PARSE (day first) ===")
ts = pd.to_datetime(raw, format="mixed", dayfirst=True, errors="coerce")
say(f"failed to parse: {int(ts.isna().sum()):,} of {len(ts):,}")
say(f"earliest: {ts.min()}")
say(f"latest:   {ts.max()}")
say("\nrows per date:")
say(ts.dt.date.value_counts().sort_index().to_string())

# 3. Hours per date
say("\n=== 3. ROWS PER HOUR, FOR EACH DATE ===")
say("(the capture ran roughly 9:00 to 17:00 each day)")
say(pd.crosstab(ts.dt.date, ts.dt.hour).to_string())

# 4. Labels per date
say("\n=== 4. LABELS PER DATE ===")
say(pd.crosstab(ts.dt.date, df["attack_label"]).T.to_string())

OUT_FILE.write_text("\n".join(lines), encoding="utf-8")
say(f"\n(saved to {OUT_FILE})")
