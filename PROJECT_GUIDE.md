# SentinelAI project guide

Read this before any interview. It explains what the project does in plain words, step by step, using your own numbers.

## 1. The story in three sentences

I took 2.8 million network flow records from a public attack dataset and turned them into a behaviour profile for each
machine for each minute. Three different detectors flag unusual behaviour, and the alarms are grouped into incidents that
say why they were flagged and point to the flows behind them. I measured honestly where this works (DoS, DDoS, brute force,
port scans) and where it fails (web attacks, bot traffic), and I can explain why.

## 2. Words you need

- **Flow**: one network conversation (who talked to whom, on which port, how many packets, how long). One row of the dataset.
- **Window**: all flows from one source IP in one minute. One row of the second table.
- **Benign / attack label**: the dataset's answer key. Used only to measure results, never given to the models as input.
- **False alarm**: the system flags something harmless. **Missed attack**: it says nothing about a real attack.
- **Precision**: of the alarms raised, the share that were real attacks. **Recall**: of the real attacks, the share that raised an alarm. **F1**: one number combining both.
- **Anomaly detection**: learn what normal looks like, flag what is different. **Supervised**: learn from labelled examples of attacks.
- **Isolation Forest**: anomaly detector. Builds random trees; points that are easy to cut off from the rest are unusual.
- **Random Forest**: supervised classifier made of many decision trees.
- **Threshold rule**: "alarm if this number is above X". Here X comes from Monday's normal traffic.
- **Episode**: one attacker IP running one attack on one day. **Base rate**: how rare attacks are (about 0.5% of windows).

## 3. What each script does

| Step | Script | In | Out | Why |
|---|---|---|---|---|
| 1 | `download_data.py` | internet | the flow table | get the data |
| 2 | `prepare_data.py` | flow table | cleaned flows with correct times | the original times were broken (see section 4) |
| 3 | `build_windows.py` | flows | one row per source IP per minute | single flows hide scans and brute force; the pattern is in the minute |
| 4 | `window_models.py` | windows | Isolation Forest scores, a profile of normal | first detector |
| 5 | `detection_layers.py` | windows | adds Random Forest and rules | detectors that fail in different places |
| 6 | `diagnose_attack_windows.py` | windows | a table of why attacks are or are not caught | explains the misses |
| 7 | `build_incidents.py` | alarmed windows | incidents, report, evaluation | something an analyst can read |
| 8 | `api.py`, `dashboard.py` | results | web API and dashboard | show it |
| - | `baseline_models.py` | flows | per-flow baseline | the comparison that shows why a random split misleads |

## 4. What we found, in order (this is your interview story)

1. **The time column was broken.** Three formats were mixed, and afternoon times were stored in 12-hour form without AM/PM. I added 12 hours to any hour before 8 and checked the result against the published attack schedule: 13 of 14 attacks fell 99.9-100% inside their official windows. Bot did not (78%), and I do not know why.
2. **A random split gives a flattering number.** Random Forest on a random split: F1 0.995. Trained on Tuesday and Wednesday and tested on Thursday and Friday: F1 0.543. The model had memorised known attacks.
3. **Per-flow detection cannot see scans or brute force.** Every single flow of a port scan looks harmless. The signal is that one source touched thousands of ports.
4. **Per-minute windows helped DoS and DDoS but not brute force.** I had predicted they would help scans and brute force too. I was wrong.
5. **The diagnosis found the real reason.** In 97-100% of FTP/SSH brute-force windows the number of flows to login ports was far above anything normal, yet the Isolation Forest did not alarm. It averages over all features, so one extreme feature gets diluted. A simple rule on that one feature caught 98% and 100%, with only 9 false windows in 149,000.
6. **Combining everything made the queue worse.** The union of detectors had a lower F1 than the rules alone, because the Isolation Forest adds most of the false alarms.
7. **Persistence fixed most of the queue.** Requiring an incident to last at least 2 alarmed minutes cut incidents from 244 to 74 a day with no loss of detected episodes (17 of 22).
8. **Some attacks stay invisible.** Web attacks (0%) look like normal web traffic; the difference is inside the request. Bot (6%) is diluted: about 8 flows a minute, only 25% of them attack flows.

## 4b. Weak points you must say yourself

- The numbers are optimistic: I designed the rules and the persistence setting after seeing the test days. A fair test needs a dataset never used here.
- The `login_flood` threshold (10 per minute) is a hand-chosen floor, not learned. An attacker who slows below 10 a minute avoids it.
- About 67 false incidents a day remain. It is not production ready.
- Most attacks come from one address (172.16.0.1), so identity must never be a feature.
- Several attack types have few windows (3 to 64). Never quote a percentage without its count.
- The platform has no authentication.

## 5. Interview questions and honest answers

**Why Isolation Forest and not Random Forest?** They answer different questions. Random Forest needs labelled attacks and only knows what it was shown: F1 fell from 0.995 on a random split to 0.543 on unseen attack types. Isolation Forest learns normal traffic only (Monday) and flags differences, so it needs no attack labels, but it flags many unusual-but-harmless things. I used both, plus rules.

**How did you handle imbalanced data?** Attacks are about 0.5% of windows (1,006 of 195,118). The Isolation Forest trains on benign data only, so no balancing is needed. The Random Forest uses balanced class weights. I report per attack type with counts instead of one average, and thresholds come from benign data.

**How did you minimise false positives?** Threshold set at the 99th percentile of normal Monday windows; high-precision rules (the login rule had 9 false windows of about 149,000); requiring 2 alarmed minutes (244 to 74 incidents a day); ranking by how many detectors agree (top 10 incidents: 40% real). About 67 false incidents a day still remain.

**How did you tell normal from anomalous?** Monday contains only benign traffic, so it defines normal: 31,931 windows to train and 13,686 to set the threshold. Normal turned out to be wide (the busiest 1% of benign windows have 276+ flows a minute), and it drifts: the per-flow false-alarm rate was 1.79% on later days against a 1% target.

**What if the attacker changes pattern?** I measured it: on attack types the model never saw, the supervised model's recall was low (flow level, Thursday-Friday: 37%, many types 0%). Specific rules can be evaded, for example by slowing a brute-force run below the threshold. Layered detectors help; retraining and per-host baselines would help more. I have not built those.

**How did you evaluate?** Splits by day, never random; detection rate per attack type with window counts; false alarms per day; episodes detected and delay to first alarm; leave-one-day-out for the Random Forest. Limitation: choices were made after seeing the test days.

**How did you secure the platform?** Honestly, only a little: the API listens on localhost by default, answers are read-only, and ground truth is hidden unless evaluation mode is on. There is no authentication. Next steps: an API key, HTTPS behind a reverse proxy, input validation, dependency scanning.

**How does it handle large volumes?** It does not stream. It aggregates 2.8 million flows into 195,118 windows in memory with pandas on 16 GB. For more, I would partition the data, use DuckDB, Polars or Spark, and compute windows incrementally, since each source and minute is independent.

**Why windows instead of single flows?** Scans and brute force are patterns across many flows. A window counts distinct ports, repeats to one target, flows to login ports and so on.

**Why not use the IP address as a feature?** In this lab most attacks come from 172.16.0.1. A model using it would score well and learn nothing about attacks.

**What surprised you?** That my prediction was wrong (windows alone did not fix brute force) and that a simple rule beat the machine-learning model on it.

**What would you do with more time?** Test on an unseen dataset first. Then per-host baselines, web server logs for web attacks, timing features for bot beaconing, an API key, and live log ingestion.

## 6. Exercises (do these to really understand it)

1. Open the dashboard, tick Evaluation mode, and open the top 3 incidents. Explain each in two sentences, without notes.
2. Change `FINAL_Q` in `detection_layers.py` to 0.99 and rerun. What happens to false alarms? Why?
3. Change `MIN_ALARMED` in `build_incidents.py` to 3. Which episodes disappear?
4. Open `results/attack_window_diagnosis.txt`. For FTP-Patator, why is the Isolation Forest blind although the login feature is extreme?
5. Explain, without reading, why leave-one-day-out is fairer than a random split and what it still does not prove.
