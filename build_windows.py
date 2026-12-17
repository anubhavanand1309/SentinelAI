"""
build_windows.py  -  Step 4 of SentinelAI: from single flows to behaviour windows

Why: a per-flow model cannot see a port scan or a brute-force run, because every
single flow looks harmless. The signal is in the PATTERN: one source touching
many ports, or hitting one service over and over. So we group all flows from the
same source IP inside the same minute into one "window" and describe how that
source behaved during the minute.

Input : data/processed/flows_clean.parquet   (from prepare_data.py)
Output: data/processed/windows.parquet       (one row per source IP per minute)

Note: this uses ALL flows, including the exact duplicates that baseline_models.py
removed. For a window, repetition IS the signal (a scan repeats), so removing
duplicates here would destroy the thing we want to measure.

Run from the SentinelAI folder:   py build_windows.py
"""

import sys
from pathlib import Path

import pandas as pd

IN_PATH = Path("data/processed/flows_clean.parquet")
OUT_PATH = Path("data/processed/windows.parquet")
OUT_TXT = Path("results/windows_summary.txt")
WINDOW = "min"  # pandas floor() alias: one minute. Try "30s" for finer windows.

NEEDED = [
    "flow_id", "source_ip", "destination_ip", "destination_port", "timestamp", "day",
    "attack_label", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "SYN Flag Count", "RST Flag Count",
]

# Service groups: WHICH kind of service a source is talking to matters as much as how much.
LOGIN_PORTS = [21, 22, 23, 3389, 5900]  # FTP, SSH, Telnet, RDP, VNC
WEB_PORTS = [80, 443, 8080, 8443]
DNS_PORT = 53

lines = []


def say(text=""):
    print(text, flush=True)
    lines.append(str(text))


if not IN_PATH.exists():
    sys.exit(f"Cannot find {IN_PATH}. Run prepare_data.py first, from the SentinelAI folder.")

df = pd.read_parquet(IN_PATH, columns=NEEDED)
say(f"loaded {len(df):,} flows")

df["attack_label"] = df["attack_label"].astype(str).str.replace("\u2013", "-", regex=False)
df["window"] = df["timestamp"].dt.floor(WINDOW)
df["is_attack"] = df["attack_label"] != "BENIGN"
df["no_reply"] = df["Total Backward Packets"] == 0
df["is_syn"] = df["SYN Flag Count"] > 0
df["is_rst"] = df["RST Flag Count"] > 0
df["bytes"] = df["Total Length of Fwd Packets"] + df["Total Length of Bwd Packets"]
df["is_login"] = df["destination_port"].isin(LOGIN_PORTS)
df["is_web"] = df["destination_port"].isin(WEB_PORTS)
df["is_dns"] = df["destination_port"] == DNS_PORT

key = ["source_ip", "window"]

say("aggregating (this takes a minute or two)...")
agg = df.groupby(key, sort=False, observed=True).agg(
    n_flows=("flow_id", "size"),
    n_dst_ips=("destination_ip", "nunique"),
    n_dst_ports=("destination_port", "nunique"),
    mean_duration=("Flow Duration", "mean"),
    mean_fwd_pkts=("Total Fwd Packets", "mean"),
    mean_bwd_pkts=("Total Backward Packets", "mean"),
    total_bytes=("bytes", "sum"),
    share_no_reply=("no_reply", "mean"),
    share_syn=("is_syn", "mean"),
    share_rst=("is_rst", "mean"),
    n_attack_flows=("is_attack", "sum"),
    n_login_flows=("is_login", "sum"),
    n_web_flows=("is_web", "sum"),
    n_dns_flows=("is_dns", "sum"),
)

# how many different well-known (< 1024) ports did the source touch? (scan indicator)
low = df[df["destination_port"] < 1024]
agg["n_low_ports"] = low.groupby(key, sort=False, observed=True)["destination_port"].nunique()
agg["n_low_ports"] = agg["n_low_ports"].fillna(0)

# how many times did this source hit its single most-targeted (host, port)?
per_target = df.groupby(key + ["destination_ip", "destination_port"], sort=False, observed=True).size()
agg["max_same_target"] = per_target.groupby(level=[0, 1], observed=True).max()
agg["max_same_target_share"] = agg["max_same_target"] / agg["n_flows"]
agg["flows_per_port"] = agg["n_flows"] / agg["n_dst_ports"].clip(lower=1)

# label of the window: the most common attack label among its attack flows
atk = df[df["is_attack"]]
counts = atk.groupby(key + ["attack_label"], sort=False, observed=True).size().reset_index(name="c")
top = counts.sort_values("c").drop_duplicates(key, keep="last").set_index(key)["attack_label"]
agg["attack_label"] = top
agg["attack_label"] = agg["attack_label"].fillna("BENIGN")
agg["is_attack"] = (agg["n_attack_flows"] > 0).astype(int)

win = agg.reset_index()
win["day"] = win["window"].dt.strftime("%Y-%m-%d")

OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
win.to_parquet(OUT_PATH)

say(f"\n=== WINDOWS ===")
say(f"windows (source IP x minute): {len(win):,}")
say(f"windows containing at least one attack flow: {int(win['is_attack'].sum()):,}")
say("\nwindows per day:")
say(win.groupby("day")[["is_attack"]].agg(windows=("is_attack", "size"), attack_windows=("is_attack", "sum")).to_string())
say("\nattack windows per attack label (a window is labelled by its most common attack):")
say(win.loc[win["is_attack"] == 1, "attack_label"].value_counts().to_string())
say("\ntop source IPs among attack windows:")
say(win.loc[win["is_attack"] == 1, "source_ip"].value_counts().head(10).to_string())
say("\nHow different do scans look? median of key features, benign vs attack windows:")
cols = ["n_flows", "n_dst_ports", "n_dst_ips", "max_same_target", "share_no_reply"]
say(win.groupby("is_attack")[cols].median().to_string())

OUT_TXT.parent.mkdir(exist_ok=True)
OUT_TXT.write_text("\n".join(lines), encoding="utf-8")
say(f"\nsaved {OUT_PATH} and {OUT_TXT}")
