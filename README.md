# SentinelAI

A research prototype that turns network flow records into per-minute behaviour profiles, flags unusual behaviour with
three different detectors, and groups the alarms into incidents with explanations and evidence.
Built and evaluated on the public CIC-IDS2017 dataset (3-7 July 2017, 2.8 million flows).

**Status:** working end to end on one prepared dataset. It is a batch analysis tool, not a live monitoring product.
Read "What it does not do" before relying on any number below.

## How it works

```
flows -> windows (one source IP x one minute) -> 3 detectors -> incidents -> API + dashboard
```

1. **prepare_data.py** repairs the timestamps (mixed formats, afternoon times stored without AM/PM) and checks them against the published attack schedule.
2. **build_windows.py** summarises each source IP's behaviour per minute (flows, distinct ports, repeats to one target, flows to login/web/DNS ports, and so on).
3. **window_models.py / detection_layers.py** run three detectors:
   - Isolation Forest, trained only on Monday's benign traffic (unsupervised);
   - Random Forest, scored leave-one-day-out (supervised);
   - threshold rules derived from Monday benign traffic (login flood, port sweep, target hammering, flow flood, web flood).
4. **build_incidents.py** merges alarms from the same source into incidents, says which detector fired, explains why (compared with normal Monday behaviour), points at the exact flows as evidence, and evaluates against ground truth.
5. **api.py** (FastAPI) and **dashboard.py** (Streamlit) serve the results. Ground truth is hidden unless evaluation mode is on.

## Results (CIC-IDS2017, split by day)

These numbers are **optimistic**: the rules and the persistence setting were designed after looking at the Tuesday-Friday results. A fair test needs data none of this saw.

| Finding | Number |
|---|---|
| Random Forest, random split (the misleading number) | F1 0.995 |
| Same model, trained Tue+Wed, tested Thu+Fri (unseen attacks) | F1 0.543 |
| FTP-Patator / SSH-Patator windows caught (login-flood rule) | 98% / 100% |
| PortScan windows caught | 63% |
| DDoS / DoS Hulk windows caught | 100% / 86% |
| Recall on non-Bot attack windows (union of detectors) | 65.9% |
| Attack episodes with at least one alarm | 17 of 22 |
| Incidents per day, before / after requiring 2 alarmed minutes | 244 / 74 |
| Share of those incidents containing a real attack | 4.5% / 8.8% |

Full tables, including the negative results: [docs/results.md](docs/results.md).

## What it does not do

- **Web attacks** (brute force, XSS, SQL injection): 0% detected. Their flows look like normal web traffic; the difference is in the request content, which flow statistics do not contain.
- **Bot traffic**: about 6% of windows. It makes up 65% of all attack windows, so overall recall figures look low.
- **Heartbleed**: 0% with the final feature set (11 windows only).
- **False alarms**: about 67 false incidents a day remain. This is not ready for a real analyst.
- **Live or raw logs**: it reads a prepared dataset only.
- **Security of the platform**: the API has no authentication. It listens on localhost by default; do not expose it.
- Counts for several attacks are small (3 to 64 windows). Quote percentages with their counts.
- The `login_flood` threshold (10 flows/minute) is a hand-set floor, not a learned value.

## Run it

Needs Python 3.10+ and about 16 GB RAM.

```
py -m pip install -r requirements.txt
py download_data.py          # fetches the CIC-IDS2017 flow table (about 370 MB)
run_all.bat                  # prepare, windows, detectors, diagnosis, incidents (10-25 min)
py -m streamlit run dashboard.py
py -m uvicorn api:app        # optional: API docs at http://127.0.0.1:8000/docs
```

Optional: `py baseline_models.py` reproduces the per-flow baseline (5-20 min).
Raw data and processed files are not in the repository (`data/`, `CIC-IDS2017/`).

## Layout

| Path | Purpose |
|---|---|
| `prepare_data.py`, `build_windows.py`, `window_models.py`, `detection_layers.py`, `build_incidents.py` | the pipeline, in order |
| `baseline_models.py` | per-flow baseline and the random-vs-day split comparison |
| `diagnose_attack_windows.py` | why each attack is or is not detected |
| `api.py`, `dashboard.py` | backend and analyst dashboard |
| `tools/` | one-off exploration scripts |
| `docs/results.md` | results log with caveats |
| `PROJECT_GUIDE.md` | plain-language walkthrough and interview preparation |

## Data credit

CIC-IDS2017, Canadian Institute for Cybersecurity, University of New Brunswick. Loaded through the `nids-datasets` package.
Known label and tool issues in this dataset are documented in the research literature; see the notes in `docs/results.md`.
