# SentinelAI results log (CIC-IDS2017, December 2026)

All numbers come from real runs on CIC-IDS2017 flows (2,827,677 flows, 3-7 July 2017).
Splits are by day, never random. Window = one source IP for one minute.
Ground-truth labels are used only to evaluate, never as model input.

## 1. Flow-level baseline (baseline_models.py), after removing 306,716 duplicate flows
Isolation Forest trained on Monday benign traffic only (alarm threshold = 1% of Monday validation flows).
Random Forest trained Tue+Wed, tested Thu+Fri.

| Test | Precision | Recall | F1 |
|---|---|---|---|
| Random Forest, random split (misleading) | 0.996 | 0.994 | 0.995 |
| Random Forest, train Tue+Wed, test Thu+Fri | 0.996 | 0.373 | 0.543 |
| Isolation Forest, test Thu+Fri | 0.547 | 0.090 | 0.154 |

Isolation Forest false-alarm rate on Tue-Fri benign flows: 1.79% (aimed for 1%: normal behaviour drifted).
Per attack (share of flows flagged, Isolation / Random Forest): PortScan 0.0 / 0.3%, FTP-Patator 0.0%, SSH-Patator 0.0%,
DDoS 15.6 / 63.5%, DoS Hulk 66.6%, Web Brute Force 0.0 / 76.1%, XSS 2.5 / 83.1%, Bot 0.6 / 0.0%.
Infiltration (36 flows), SQL injection (21) and Heartbleed (11) are too small to quote.

## 2. Window-level detection (window_models.py)
Isolation Forest, 1% false-alarm threshold. v1 = 13 behaviour features, v2 = v1 + 4 service features
(flows to login ports, web ports, DNS, distinct well-known ports). Counts are windows (minutes).

| Attack | Windows | v1 | v2 |
|---|---|---|---|
| DDoS | 22 | 100% | 100% |
| DoS Hulk | 21 | 85.7% | 85.7% |
| PortScan | 27 | 7.4% | 37.0% |
| Infiltration | 28 | 42.9% | 64.3% |
| Heartbleed | 11 | 100% | 0% (regression) |
| FTP-Patator / SSH-Patator | 64 / 63 | 0% / 0% | 1.6% / 0% |
| Web attacks (3 types) | 68 | 0% | 0% |
| Bot | 648 | 5.7% | 6.0% |

Overall F1 barely moved (0.099 to 0.104). Random Forest on a random split of windows reached only F1 0.554, so window
features alone do not separate many attacks even in-distribution. An earlier time-split Random Forest caught 77% of
Web Brute Force and 38% of XSS; that did not survive leave-one-day-out (0%), so it is not a reliable result.

## 3. Layered detection (detection_layers.py), Tue-Fri windows
Detectors: Isolation Forest (v2), Random Forest scored leave-one-day-out, and threshold rules from Monday benign traffic.
login_flood fires above 10 login-port flows per minute. That threshold is a sanity floor chosen by me after seeing the
diagnosis, not a learned value (the Monday quantile was lower at every level tried).

| Detector | False alarms | Precision | Recall | F1 |
|---|---|---|---|---|
| Isolation Forest | 1,573 | 0.083 | 0.141 | 0.104 |
| Random Forest (leave-one-day-out) | 42 | 0.506 | 0.043 | 0.079 |
| Rules | 232 | 0.476 | 0.210 | 0.291 |
| Union | 1,618 | 0.145 | 0.273 | 0.190 |

Recall excluding Bot (358 non-Bot attack windows): isolation 0.288, random forest 0.120, rules 0.584, union 0.659.
Rules alone beat the union on F1: the Isolation Forest adds almost all of the false alarms.
FTP-Patator 98% and SSH-Patator 100% of windows are now caught, with first alarm 2 and 0 minutes after the attack began.

## 4. Incidents (build_incidents.py)
977 incidents, 44 (4.5%) contain a real attack, about 233 false-alarm incidents per day. False alarms are spread
evenly across about 25 internal hosts, so allow-listing a few hosts would not fix it.
Precision of the top-ranked incidents: top 10 = 40%, top 25 = 20%, top 50 = 12%, top 100 = 8%.
Incidents flagged by login_flood or port_sweep (together with the Isolation Forest): 5 of 5 contain a real attack.
Isolation-Forest-only incidents: 778, of which 23 (3%) contain a real attack.
17 of 22 attack episodes had at least one alarm (episode = one attacker IP running one attack on one day).

Requiring persistence (keep incidents with at least N alarmed minutes):

| N | Incidents | Per day | Contain a real attack | Share | Episodes detected |
|---|---|---|---|---|---|
| 1 | 977 | 244 | 44 | 4.5% | 17 of 22 |
| 2 | 294 | 74 | 26 | 8.8% | 17 of 22 |
| 3 | 131 | 33 | 20 | 15.3% | 15 of 22 |
| 5 | 52 | 13 | 13 | 25.0% | 13 of 22 |

N = 2 cuts the analyst queue by about 70% with no loss of detected episodes. It is the default in the report and
dashboard. The justification is that attacks last while benign spikes mostly do not, but the value was picked after
seeing this sweep on the test days, so it is one more optimistic design choice.

## 5. Not detected, and why (hypotheses, not proven)
- Bot (648 windows, 65% of all attack windows): about 8 flows per window and only about 25% of them attack flows.
  Indistinguishable from normal traffic at this granularity.
- Web brute force, XSS, SQL injection: normal-looking HTTP flows; the difference is in request content, which flow
  statistics do not contain.
- Heartbleed: caught by the 13-feature model, lost when four features were added.

## 6. Caveats to state in any write-up
- Detectors and rules were designed after seeing Tue-Fri results, so those numbers are optimistic.
  A fair final test needs a dataset never used here (for example UNSW-NB15 or CSE-CIC-IDS2018).
- Leave-one-day-out trains on later days too, and DoS and DDoS are similar attack families seen on different days.
- Attack windows are small in count for most types: quote them with the count.
- Most attacks come from one address (172.16.0.1). Never use IP identity as a feature.
- The label timing for Bot does not match the published schedule (78% of its flows inside the window).
