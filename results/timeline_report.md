# SentinelAI incident report

Alarms come from up to three detectors (an Isolation Forest trained only on Monday benign traffic, a Random Forest scored leave-one-day-out, and threshold rules); each incident lists which fired. Alarmed windows from one source IP less than 5 minutes apart are merged into one incident. Incidents with fewer than 2 alarmed minutes are left out of this report. The 10 highest-scoring of the rest are written up below.

Every statement in an incident is computed from the flows listed as evidence. The *ground truth* line is for evaluating the system only and was never visible to the model.

## Incident 1: 172.16.0.1
- **When:** 2017-07-07 15:56 to 16:17  (21 min)
- **Size:** 21 alarmed minute(s), 128,025 flows, peak detector score 3.500
- **Detected by:** isolation_forest, random_forest, rule:flow_flood, rule:target_hammering, rule:web_flood
- **Why it was flagged** (peak minute, compared with normal Monday behaviour):
  - averaged 6,576.0 flows per destination port (normal: median 1.00, 99th percentile 85.66)
  - opened 6,576 flows to web ports (80, 443, 8080, 8443) (normal: median 0.00, 99th percentile 143.00)
  - hit a single host and port 6,576 times (normal: median 1.00, 99th percentile 153.00)
- **Most targeted:** 192.168.10.50:80 (128,022 flows); 192.168.10.15:8080 (1 flows); 192.168.10.8:8080 (1 flows)
- **Evidence:** 128,025 flows, flow_id 2620839 to 2799489 (sample: 2620839, 2620840, 2620841, 2620842, 2620843)
- **Ground truth (evaluation only):** DDoS: 128,022 flows, BENIGN: 3 flows

| minute | flows | distinct ports | distinct hosts | detector score | alarm |
|---|---|---|---|---|---|
| 15:56 | 2,438 | 1 | 1 | 3.499 | yes |
| 15:57 | 8,244 | 1 | 1 | 3.499 | yes |
| 15:58 | 6,576 | 1 | 1 | 3.500 | yes |
| 15:59 | 6,607 | 1 | 1 | 3.499 | yes |
| 16:00 | 6,532 | 1 | 1 | 3.499 | yes |
| 16:01 | 6,977 | 1 | 1 | 3.500 | yes |
| 16:02 | 6,889 | 1 | 1 | 3.500 | yes |
| 16:03 | 6,778 | 1 | 1 | 3.500 | yes |
| 16:04 | 6,364 | 1 | 1 | 3.499 | yes |
| 16:05 | 6,273 | 1 | 1 | 3.500 | yes |
| 16:06 | 5,954 | 1 | 1 | 3.499 | yes |
| 16:07 | 6,053 | 1 | 1 | 3.500 | yes |

## Incident 2: 172.16.0.1
- **When:** 2017-07-05 10:43 to 11:01  (18 min)
- **Size:** 18 alarmed minute(s), 229,846 flows, peak detector score 3.499
- **Detected by:** isolation_forest, random_forest, rule:flow_flood, rule:target_hammering, rule:web_flood
- **Why it was flagged** (peak minute, compared with normal Monday behaviour):
  - averaged 13,631.0 flows per destination port (normal: median 1.00, 99th percentile 85.66)
  - opened 13,631 flows to web ports (80, 443, 8080, 8443) (normal: median 0.00, 99th percentile 143.00)
  - hit a single host and port 13,631 times (normal: median 1.00, 99th percentile 153.00)
- **Most targeted:** 192.168.10.50:80 (229,776 flows); 192.168.10.51:48877 (1 flows); 192.168.10.51:48880 (1 flows)
- **Evidence:** 229,846 flows, flow_id 1049889 to 1641921 (sample: 1049889, 1049890, 1049891, 1049892, 1049893)
- **Ground truth (evaluation only):** DoS Hulk: 229,776 flows, BENIGN: 70 flows

| minute | flows | distinct ports | distinct hosts | detector score | alarm |
|---|---|---|---|---|---|
| 10:43 | 17,706 | 8 | 2 | 3.499 | yes |
| 10:44 | 16,896 | 16 | 2 | 3.499 | yes |
| 10:45 | 13,919 | 13 | 2 | 2.500 | yes |
| 10:46 | 10,868 | 13 | 2 | 2.500 | yes |
| 10:47 | 13,225 | 13 | 2 | 2.499 | yes |
| 10:48 | 13,768 | 13 | 2 | 2.500 | yes |
| 10:49 | 10,399 | 1 | 1 | 3.499 | yes |
| 10:50 | 14,001 | 1 | 1 | 3.499 | yes |
| 10:51 | 10,210 | 1 | 1 | 3.499 | yes |
| 10:52 | 13,631 | 1 | 1 | 3.499 | yes |
| 10:53 | 13,737 | 1 | 1 | 3.499 | yes |
| 10:54 | 10,286 | 1 | 1 | 3.499 | yes |

## Incident 3: 172.16.0.1
- **When:** 2017-07-05 11:10 to 11:20  (10 min)
- **Size:** 8 alarmed minute(s), 10,416 flows, peak detector score 3.499
- **Detected by:** isolation_forest, random_forest, rule:flow_flood, rule:target_hammering, rule:web_flood
- **Why it was flagged** (peak minute, compared with normal Monday behaviour):
  - opened 2,017 flows to web ports (80, 443, 8080, 8443) (normal: median 0.00, 99th percentile 143.00)
  - hit a single host and port 2,017 times (normal: median 1.00, 99th percentile 153.00)
  - opened 2,038 flows in one minute (normal: median 1.00, 99th percentile 276.00)
- **Most targeted:** 192.168.10.50:80 (10,293 flows); 192.168.10.51:49434 (1 flows); 192.168.10.51:49437 (1 flows)
- **Evidence:** 10,440 flows, flow_id 1305093 to 1666475 (sample: 1305093, 1305094, 1305095, 1305096, 1305097)
- **Ground truth (evaluation only):** DoS GoldenEye: 10,293 flows, BENIGN: 147 flows

| minute | flows | distinct ports | distinct hosts | detector score | alarm |
|---|---|---|---|---|---|
| 11:10 | 711 | 1 | 1 | 3.498 | yes |
| 11:11 | 1,161 | 19 | 2 | 3.498 | yes |
| 11:12 | 1,968 | 13 | 2 | 2.499 | yes |
| 11:13 | 2,066 | 19 | 2 | 3.499 | yes |
| 11:14 | 331 | 20 | 2 | 1.495 | yes |
| 11:15 | 12 | 12 | 1 | 0.437 | no |
| 11:16 | 12 | 12 | 1 | 0.437 | no |
| 11:17 | 1,345 | 16 | 2 | 3.498 | yes |
| 11:18 | 2,038 | 22 | 2 | 3.499 | yes |
| 11:19 | 796 | 21 | 2 | 3.498 | yes |

## Incident 4: 192.168.10.8
- **When:** 2017-07-06 15:01 to 15:51  (50 min)
- **Size:** 36 alarmed minute(s), 67,295 flows, peak detector score 2.500
- **Detected by:** isolation_forest, rule:flow_flood, rule:login_flood, rule:port_sweep, rule:target_hammering
- **Why it was flagged** (peak minute, compared with normal Monday behaviour):
  - set the RST flag on 0% of its flows (normal: median 0.00, 99th percentile 0.00)
  - touched 940 different destination ports (normal: median 1.00, 99th percentile 15.00)
  - touched 146 different well-known ports (below 1024) (normal: median 0.00, 99th percentile 5.00)
- **Most targeted:** 192.168.10.3:53 (3,373 flows); 192.168.10.50:80 (214 flows); 192.168.10.9:1042 (128 flows)
- **Evidence:** 67,955 flows, flow_id 1775778 to 1896683 (sample: 1775778, 1775780, 1775796, 1775804, 1775820)
- **Ground truth (evaluation only):** BENIGN: 67,937 flows, Infiltration: 18 flows

| minute | flows | distinct ports | distinct hosts | detector score | alarm |
|---|---|---|---|---|---|
| 15:01 | 234 | 4 | 40 | 1.495 | yes |
| 15:02 | 31 | 3 | 7 | 0.465 | no |
| 15:03 | 24 | 4 | 13 | 0.472 | no |
| 15:04 | 38 | 4 | 23 | 0.476 | no |
| 15:05 | 2,029 | 1004 | 3 | 2.498 | yes |
| 15:06 | 95 | 8 | 19 | 0.491 | no |
| 15:07 | 1,093 | 971 | 5 | 2.496 | yes |
| 15:08 | 1,012 | 947 | 7 | 2.495 | yes |
| 15:09 | 2,046 | 1007 | 13 | 2.498 | yes |
| 15:10 | 3,051 | 1011 | 7 | 2.498 | yes |
| 15:11 | 1,041 | 1004 | 3 | 2.496 | yes |
| 15:12 | 999 | 957 | 4 | 2.496 | yes |

## Incident 5: 192.168.10.8
- **When:** 2017-07-06 14:52 to 14:55  (3 min)
- **Size:** 2 alarmed minute(s), 981 flows, peak detector score 2.500
- **Detected by:** isolation_forest, rule:flow_flood, rule:web_flood
- **Why it was flagged** (peak minute, compared with normal Monday behaviour):
  - moved 35,928,497 bytes (normal: median 24.00, 99th percentile 2,309,006.72)
  - opened 447 flows to web ports (80, 443, 8080, 8443) (normal: median 0.00, 99th percentile 143.00)
  - opened 859 flows in one minute (normal: median 1.00, 99th percentile 276.00)
- **Most targeted:** 192.168.10.3:53 (443 flows); 23.54.187.27:80 (36 flows); 89.184.81.135:443 (28 flows)
- **Evidence:** 1,039 flows, flow_id 1762629 to 1765519 (sample: 1762629, 1762630, 1762631, 1762632, 1762633)
- **Ground truth (evaluation only):** BENIGN: 1,039 flows

| minute | flows | distinct ports | distinct hosts | detector score | alarm |
|---|---|---|---|---|---|
| 14:52 | 859 | 5 | 109 | 2.500 | yes |
| 14:53 | 58 | 7 | 21 | 0.483 | no |
| 14:54 | 122 | 7 | 43 | 1.495 | yes |

## Incident 6: 192.168.10.8
- **When:** 2017-07-04 09:11 to 09:17  (6 min)
- **Size:** 3 alarmed minute(s), 2,930 flows, peak detector score 2.500
- **Detected by:** isolation_forest, rule:flow_flood, rule:target_hammering, rule:web_flood
- **Why it was flagged** (peak minute, compared with normal Monday behaviour):
  - moved 21,584,378 bytes (normal: median 24.00, 99th percentile 2,309,006.72)
  - opened 1,057 DNS flows (normal: median 0.00, 99th percentile 151.00)
  - hit a single host and port 1,057 times (normal: median 1.00, 99th percentile 153.00)
- **Most targeted:** 192.168.10.3:53 (1,433 flows); 162.208.20.178:80 (400 flows); 46.229.145.10:80 (62 flows)
- **Evidence:** 2,961 flows, flow_id 533358 to 975028 (sample: 533358, 533359, 533360, 533562, 533563)
- **Ground truth (evaluation only):** BENIGN: 2,961 flows

| minute | flows | distinct ports | distinct hosts | detector score | alarm |
|---|---|---|---|---|---|
| 09:11 | 210 | 10 | 25 | 1.498 | yes |
| 09:12 | 16 | 3 | 3 | 0.458 | no |
| 09:13 | 12 | 4 | 10 | 0.475 | no |
| 09:14 | 3 | 2 | 3 | 0.432 | no |
| 09:15 | 1,829 | 6 | 178 | 2.500 | yes |
| 09:16 | 891 | 5 | 88 | 2.499 | yes |

## Incident 7: 192.168.10.25
- **When:** 2017-07-04 15:15 to 15:21  (6 min)
- **Size:** 3 alarmed minute(s), 2,185 flows, peak detector score 2.500
- **Detected by:** isolation_forest, rule:flow_flood, rule:web_flood
- **Why it was flagged** (peak minute, compared with normal Monday behaviour):
  - opened 1,118 flows to web ports (80, 443, 8080, 8443) (normal: median 0.00, 99th percentile 143.00)
  - moved 14,479,590 bytes (normal: median 24.00, 99th percentile 2,309,006.72)
  - opened 1,341 flows in one minute (normal: median 1.00, 99th percentile 276.00)
- **Most targeted:** 192.168.10.3:53 (367 flows); 178.172.160.2:443 (254 flows); 23.217.38.252:443 (95 flows)
- **Evidence:** 2,471 flows, flow_id 740127 to 975019 (sample: 740127, 740128, 740134, 740202, 740203)
- **Ground truth (evaluation only):** BENIGN: 2,471 flows

| minute | flows | distinct ports | distinct hosts | detector score | alarm |
|---|---|---|---|---|---|
| 15:15 | 150 | 8 | 22 | 1.494 | yes |
| 15:16 | 34 | 3 | 9 | 0.478 | no |
| 15:17 | 55 | 7 | 13 | 0.483 | no |
| 15:18 | 197 | 3 | 40 | 0.493 | no |
| 15:19 | 1,341 | 10 | 183 | 2.500 | yes |
| 15:20 | 694 | 5 | 102 | 2.499 | yes |

## Incident 8: 192.168.10.9
- **When:** 2017-07-04 16:21 to 16:30  (9 min)
- **Size:** 7 alarmed minute(s), 8,031 flows, peak detector score 2.500
- **Detected by:** isolation_forest, rule:flow_flood, rule:target_hammering, rule:web_flood
- **Why it was flagged** (peak minute, compared with normal Monday behaviour):
  - opened 852 flows to web ports (80, 443, 8080, 8443) (normal: median 0.00, 99th percentile 143.00)
  - opened 1,303 flows in one minute (normal: median 1.00, 99th percentile 276.00)
  - moved 10,359,444 bytes (normal: median 24.00, 99th percentile 2,309,006.72)
- **Most targeted:** 192.168.10.3:53 (3,654 flows); 162.208.20.178:443 (452 flows); 8.41.222.134:443 (166 flows)
- **Evidence:** 8,085 flows, flow_id 772860 to 975050 (sample: 772860, 772861, 772962, 772963, 773028)
- **Ground truth (evaluation only):** BENIGN: 8,085 flows

| minute | flows | distinct ports | distinct hosts | detector score | alarm |
|---|---|---|---|---|---|
| 16:21 | 418 | 3 | 64 | 1.498 | yes |
| 16:22 | 47 | 2 | 28 | 0.477 | no |
| 16:23 | 7 | 4 | 4 | 0.467 | no |
| 16:24 | 267 | 3 | 46 | 1.495 | yes |
| 16:25 | 1,800 | 3 | 162 | 2.500 | yes |
| 16:26 | 1,858 | 3 | 165 | 2.500 | yes |
| 16:27 | 1,303 | 6 | 135 | 2.500 | yes |
| 16:28 | 1,527 | 4 | 113 | 2.500 | yes |
| 16:29 | 858 | 4 | 67 | 2.499 | yes |

## Incident 9: 192.168.10.15
- **When:** 2017-07-05 10:13 to 10:21  (8 min)
- **Size:** 6 alarmed minute(s), 4,889 flows, peak detector score 2.500
- **Detected by:** isolation_forest, rule:flow_flood, rule:target_hammering, rule:web_flood
- **Why it was flagged** (peak minute, compared with normal Monday behaviour):
  - moved 27,511,285 bytes (normal: median 24.00, 99th percentile 2,309,006.72)
  - averaged 420.3 flows per destination port (normal: median 1.00, 99th percentile 85.66)
  - opened 1,261 flows in one minute (normal: median 1.00, 99th percentile 276.00)
- **Most targeted:** 192.168.10.3:53 (2,346 flows); 192.229.211.40:80 (165 flows); 162.208.20.178:80 (69 flows)
- **Evidence:** 5,046 flows, flow_id 1018613 to 1666394 (sample: 1018613, 1018616, 1018625, 1018628, 1018632)
- **Ground truth (evaluation only):** BENIGN: 5,046 flows

| minute | flows | distinct ports | distinct hosts | detector score | alarm |
|---|---|---|---|---|---|
| 10:13 | 606 | 3 | 112 | 1.499 | yes |
| 10:14 | 12 | 2 | 10 | 0.459 | no |
| 10:15 | 1,261 | 3 | 187 | 2.500 | yes |
| 10:16 | 1,025 | 3 | 107 | 2.500 | yes |
| 10:17 | 1,334 | 6 | 213 | 2.500 | yes |
| 10:18 | 420 | 4 | 94 | 1.497 | yes |
| 10:19 | 145 | 3 | 43 | 0.489 | no |
| 10:20 | 243 | 5 | 55 | 1.498 | yes |

## Incident 10: 192.168.10.14
- **When:** 2017-07-06 14:50 to 15:04  (14 min)
- **Size:** 5 alarmed minute(s), 2,730 flows, peak detector score 2.500
- **Detected by:** isolation_forest, rule:flow_flood, rule:target_hammering, rule:web_flood
- **Why it was flagged** (peak minute, compared with normal Monday behaviour):
  - moved 47,181,367 bytes (normal: median 24.00, 99th percentile 2,309,006.72)
  - opened 1,087 flows in one minute (normal: median 1.00, 99th percentile 276.00)
  - opened 534 flows to web ports (80, 443, 8080, 8443) (normal: median 0.00, 99th percentile 143.00)
- **Most targeted:** 192.168.10.3:53 (1,462 flows); 97.64.84.112:80 (254 flows); 72.5.205.22:80 (118 flows)
- **Evidence:** 3,443 flows, flow_id 1760112 to 1781070 (sample: 1760112, 1760130, 1760154, 1760157, 1760159)
- **Ground truth (evaluation only):** BENIGN: 3,443 flows

| minute | flows | distinct ports | distinct hosts | detector score | alarm |
|---|---|---|---|---|---|
| 14:50 | 570 | 5 | 83 | 1.499 | yes |
| 14:51 | 8 | 3 | 5 | 0.448 | no |
| 14:52 | 26 | 3 | 20 | 0.482 | no |
| 14:53 | 110 | 5 | 25 | 0.487 | no |
| 14:54 | 24 | 4 | 13 | 0.467 | no |
| 14:55 | 1,087 | 4 | 150 | 2.500 | yes |
| 14:56 | 447 | 6 | 88 | 1.498 | yes |
| 14:57 | 132 | 3 | 52 | 0.491 | no |
| 14:58 | 99 | 3 | 35 | 0.493 | no |
| 14:59 | 81 | 5 | 25 | 0.493 | no |
| 15:00 | 127 | 3 | 18 | 0.492 | no |
| 15:01 | 416 | 3 | 70 | 1.498 | yes |
