"""
diagnose_attack_windows.py  -  why are some attacks invisible at the window level?

For each attack type this prints what its windows actually look like, so we can
test explanations instead of guessing:

  - windows:            how many minutes of this attack exist
  - median flows:       how busy the source was in those minutes
  - attack share:       what fraction of the source's flows in the window were
                        the attack (low = the attack is diluted by normal traffic
                        from the SAME source IP in the same minute)
  - above p99 (n_flows / ports / same-target): share of windows where that feature
                        exceeds the benign 99th percentile from Monday
  - median score / alarmed: the Isolation Forest score and how often it alarmed
  - top sources:        which source IPs these windows come from

It also shows how much benign traffic comes from the same source IPs.

Inputs : data/processed/window_scores.parquet, results/benign_profile.csv
Run from the SentinelAI folder:   py diagnose_attack_windows.py
Output : results/attack_window_diagnosis.txt
"""

import sys
from pathlib import Path

import pandas as pd

SCORES = Path("data/processed/window_scores.parquet")
PROFILE = Path("results/benign_profile.csv")
OUT = Path("results/attack_window_diagnosis.txt")
MONDAY = "2017-07-03"

lines = []


def say(text=""):
    print(text, flush=True)
    lines.append(str(text))


for p in (SCORES, PROFILE):
    if not p.exists():
        sys.exit(f"Cannot find {p}. Run window_models.py first.")

w = pd.read_parquet(SCORES)
profile = pd.read_csv(PROFILE, index_col=0)
w = w[w["day"] != MONDAY].copy()
w["attack_share"] = w["n_attack_flows"] / w["n_flows"]

alarmed_scores = w.loc[w["if_alarm"], "if_score"]
threshold = alarmed_scores.min() if len(alarmed_scores) else float("nan")
say(f"alarm threshold (smallest alarmed score): {threshold:.4f}")
say(f"benign p99 from Monday: n_flows {profile.loc['n_flows', 'p99']:.1f}, "
    f"n_dst_ports {profile.loc['n_dst_ports', 'p99']:.1f}, "
    f"max_same_target {profile.loc['max_same_target', 'p99']:.1f}")

atk = w[w["is_attack"] == 1]
rows = []
for label, g in atk.groupby("attack_label"):
    rows.append(
        {
            "attack": label,
            "windows": len(g),
            "median_flows": g["n_flows"].median(),
            "attack_share": f"{g['attack_share'].median():.0%}",
            "n_flows>p99": f"{(g['n_flows'] > profile.loc['n_flows', 'p99']).mean():.0%}",
            "ports>p99": f"{(g['n_dst_ports'] > profile.loc['n_dst_ports', 'p99']).mean():.0%}",
            "same_target>p99": f"{(g['max_same_target'] > profile.loc['max_same_target', 'p99']).mean():.0%}",
            **{
                f"{c}>p99": f"{(g[c] > profile.loc[c, 'p99']).mean():.0%}"
                for c in ("n_login_flows", "n_web_flows", "n_low_ports")
                if c in profile.index
            },
            "median_score": round(g["if_score"].median(), 3),
            "alarmed": f"{g['if_alarm'].mean():.0%}",
        }
    )
say("\n=== WHAT EACH ATTACK LOOKS LIKE, PER WINDOW ===")
say(pd.DataFrame(rows).to_string(index=False))

say("\n=== TOP SOURCE IPs PER ATTACK (windows) ===")
for label, g in atk.groupby("attack_label"):
    top = g["source_ip"].value_counts().head(3)
    say(f"{label:<28}" + ", ".join(f"{ip} ({n})" for ip, n in top.items()))

say("\n=== BENIGN TRAFFIC FROM THE SAME SOURCE IPs ===")
atk_ips = atk["source_ip"].value_counts().head(8).index
for ip in atk_ips:
    g = w[w["source_ip"] == ip]
    say(f"{ip:<16} attack windows {int(g['is_attack'].sum()):>5}   benign windows {int((g['is_attack'] == 0).sum()):>5}")

say("\n=== ARE THE MISSED ATTACK WINDOWS ALREADY INSIDE THE NORMAL RANGE? ===")
missed = atk[~atk["if_alarm"]]
say(f"missed attack windows: {len(missed):,} of {len(atk):,}")
cols = ["n_flows", "n_dst_ports", "max_same_target", "share_no_reply", "mean_duration"]
say("median of missed attack windows vs benign Monday windows:")
cmp = pd.DataFrame({"missed_attack": missed[cols].median(), "benign_monday_median": profile.loc[cols, "median"],
                    "benign_monday_p99": profile.loc[cols, "p99"]})
say(cmp.round(2).to_string())

OUT.parent.mkdir(exist_ok=True)
OUT.write_text("\n".join(lines), encoding="utf-8")
say(f"\nsaved {OUT}")
