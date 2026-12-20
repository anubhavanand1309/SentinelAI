"""Downloads UNSW-NB15's flow table (about 183 MB, once) and shows what is in it.
Run from the SentinelAI folder:  py tools\inspect_unsw.py
Output is also saved to results/inspect_unsw_output.txt"""

import re
from pathlib import Path

import pandas as pd
import pyarrow.parquet as pq

PATH = Path("UNSW-NB15/Network-Flows/UNSW_Flow.parquet")
OUT = Path("results/inspect_unsw_output.txt")
lines = []


def say(text=""):
    print(text, flush=True)
    lines.append(str(text))


if not PATH.exists():
    from huggingface_hub import hf_hub_download

    say("downloading UNSW_Flow.parquet (about 183 MB)...")
    hf_hub_download(
        repo_id="rdpahalavan/UNSW-NB15",
        filename="Network-Flows/UNSW_Flow.parquet",
        repo_type="dataset",
        local_dir="UNSW-NB15",
    )

pf = pq.ParquetFile(PATH)
names = pf.schema_arrow.names
say(f"rows: {pf.metadata.num_rows:,}   row groups: {pf.metadata.num_row_groups}   columns: {len(names)}")
say("\n=== COLUMNS ===")
for field in pf.schema_arrow:
    say(f"  {field.name}: {field.type}")


def pick(pattern):
    return [c for c in names if re.search(pattern, c.lower())]


label_cols = pick(r"label|attack|class")
time_cols = pick(r"time|stamp|date|start|end")
ip_cols = pick(r"(^|[^a-z])ip([^a-z]|$)|srcip|dstip|address")
port_cols = pick(r"port")
cols = list(dict.fromkeys(label_cols + time_cols + ip_cols + port_cols))
say(f"\nlabel-like columns: {label_cols}")
say(f"time-like columns:  {time_cols}")
say(f"ip-like columns:    {ip_cols}")
say(f"port-like columns:  {port_cols}")

if cols:
    df = pd.read_parquet(PATH, columns=cols)
    say("\n=== FIRST 3 ROWS OF THOSE COLUMNS ===")
    say(df.head(3).to_string())
    for c in label_cols:
        say(f"\n=== VALUE COUNTS: {c} ===")
        say(df[c].value_counts().head(20).to_string())
    for c in time_cols:
        say(f"\n=== {c}: dtype {df[c].dtype}, min {df[c].min()}, max {df[c].max()} ===")

OUT.parent.mkdir(exist_ok=True)
OUT.write_text("\n".join(lines), encoding="utf-8")
say(f"\nsaved {OUT}")