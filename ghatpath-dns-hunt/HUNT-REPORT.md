# Task 3: Threat Hunt in DNS Logs — hunt report (16–22 Nov 2026 IST)

## Summary for the security lead

1. **Three devices are compromised and should be isolated first:** `BGM-CTR-02` (beaconing since Tue 17 Nov 14:25 IST, still active 22 Nov night), `HQ-LT-ACC07` (DGA bursts 19–21 Nov after an `invoice-viewer-pro.example` visit), and `HQ-SRV-RPT01` (DNS tunnel on Sat 21 Nov 01:11–02:35 IST).
2. **Data-proven exfiltration:** `HQ-SRV-RPT01` sent a 72,657-byte CSV bookings payload (1,200 rows, travel dates 1–30 Nov 2026) out in DNS TXT query names to `cloudsync-backup.example`; no decoded rows are reproduced here.
3. The depot "restarted Friday, still slow" story fits `BGM-CTR-02`: the beacon survived the restart and an IP change. The provider's 19 Nov threat-list notice is consistent with `HQ-LT-ACC07`'s first DGA session that morning, attributed by DHCP lease to that laptop (then 10.10.1.37).
4. Recommended blocks for both resolvers are in `blocklist.txt` (79 domains: 5 infrastructure/precursor domains, 3 resolving DGA domains, and 71 other DGA names seen this week); daily detections are in `detections.md` (1 H1 alert, 65 H2 bucket alerts, 1 H3 alert on the week replay, 0 false alarms after allow-listing).

## Method and clean table

Both resolver logs were loaded into one timezone-aware table with the finished helpers in
`starter/dnshunt.py` (8/8 tests pass): HQ timestamps are UTC (`Z`) and were converted to IST;
depot timestamps are IST with no zone marker and were attached to IST; names were lower-cased
with any trailing dot removed (depot log keeps the case the device sent); and every record's
hostname was set with `Leases.host_at(ip, ts)` using the half-open DHCP intervals
`[lease_start_utc, lease_end_utc)` plus static assets. Counts below are after removing exact
duplicate lines, as the brief requires.

| Log | Raw lines | Damaged set aside | Exact duplicates removed | Records used |
| --- | ---: | ---: | ---: | ---: |
| `logs/dns-hq.jsonl.gz` (UTC) | 82,834 | 0 | 0 | 82,834 |
| `logs/dns-depots.log.gz` (IST) | 37,830 | 2 | 57 | 37,771 |
| **Total** | **120,664** | **2** | **57** | **120,605** |

Window covered: **2026-11-16 00:00:07 to 2026-11-22 23:59:48 IST**. Every one of the 120,605
records attributed to a hostname (0 unattributed), which matters because IPs move: e.g.
`BGM-CTR-02` held 10.23.0.42 until Fri 20 Nov 06:09:40 IST then 10.23.0.57 from 06:13:55 IST,
and 10.23.0.42 was later leased to `BGM-OFF-01`; `HQ-LT-ACC07` used 10.10.1.189 (to 18 Nov),
10.10.1.37 (19 Nov), 10.10.1.112 (20 Nov) and 10.10.1.64 (21 Nov). IP-only attribution would
have misassigned all of that. `python3 hunt_analysis.py` reproduces the load report and the
measurements in this report; `python3 detections_run.py` reproduces the detection counts;
`python3 measure_tunnel.py` reproduces the tunnel aggregates without printing decoded rows.

### What normal looks like (before hunting)

Busiest registered domains after dedupe: `ghatpath.example` 24,650; `gcl.internal` 21,992;
`fastcdn.example` 17,479; `avshield.example` 10,326; `officecloud.example` 8,642;
`jobsbatmya360.example` 4,232 (66 hosts); `typeface.example` 3,705; `gaonportal.example` 2,000
(66 hosts); `osvendor.example` 1,564. Removing the 17 `known_services.csv` domains leaves
many ordinary many-host web domains (jobs, travel, food, shopping sites asked for by 54–66
devices), plus the single-host anomalies below and `sahyapay.example` (744 queries, only the
two booking servers — explained by change CHG-2026-118, see benign look-alikes). Hourly
volume follows the working day (quiet 00:00–05:00, peak 09:00–17:00), so night-time regularity
from a single device stands out. The busiest hostname overall is the malicious
`BGM-CTR-02` (3,123 queries), ahead of `HQ-LT-ACC07` (2,812, inflated by its DGA bursts).

## H1 — Beaconing: CONFIRMED on BGM-CTR-02

**Looked for:** one hostname asking the same registered domain many times across many hours,
including nights, with near-equal gaps.

**Found:** `BGM-CTR-02` (Belagavi ticket counter PC) → `status.cdn-mirror-sync.example`, the
only device that ever queried `cdn-mirror-sync.example`. First seen **2026-11-17 14:25:07 IST**
(Tuesday — matching "very slow since Tuesday"), last seen 2026-11-22 23:59:12 IST, still
running at the end of the week.

| Date (IST) | 17 Nov (from 14:25) | 18 Nov | 19 Nov | 20 Nov | 21 Nov | 22 Nov |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Beacon queries | 116 | 291 | 289 | 288 | 289 | 289 |

Gap statistics (1,561 gaps): median **297.1 s**, mean 298.8 s, population sd 27.2 s
(CV 0.092); excluding the single 644.9 s gap that spans the Friday restart/IP change, gaps run
255.0–344.7 s around a ~5-minute rhythm, about 12 queries every hour around the clock. The
restart (CHG-2026-121, Fri 20 Nov 06:10 IST) did **not** stop it: last old-IP beacon
06:05:10 IST, first new-IP (10.23.0.57) beacon 06:15:55 IST, then uninterrupted. The queried
name never changes and carries no visible data labels, so the qnames themselves show no bulk
exfiltration; depot logs record only `ancount`, not answers, so any downlink content cannot be
seen in this data. Finding `H-01` in `findings.csv`.

## H2 — Domain generation (DGA): CONFIRMED on HQ-LT-ACC07

**Looked for:** bursts of many different random-looking NXDOMAIN names from one device, with
one name in each burst resolving.

**Found:** `HQ-LT-ACC07` (Accounts staff laptop) ran repeated bursts roughly every 20 minutes
on three consecutive working days, each burst trying a fresh wordlist where exactly one name
resolved and the rest returned NXDOMAIN. No other device shows this pattern; the re-imaged
Accounts laptops `HQ-LT-ACC01`–`HQ-LT-ACC03` (CHG-2026-119, 19 Nov 09:00 IST) had only 1–2
one-off NXDOMAIN typos all week. `HQ-LT-ACC07` was the one Accounts laptop *not* re-imaged
("booked for next week").

| Date (IST) | Bursts | NX names / burst | NXDOMAIN queries | Resolving domain (first seen, queries that day) |
| --- | ---: | ---: | ---: | --- |
| Wed 19 Nov, 10:02 IST–18:01 IST | 25 | 23 | 575 | `bzd4oepvbncride.example` (10:02:06, 25) |
| Thu 20 Nov, 09:49 IST–18:28 IST | 27 | 31 | 838* | `vxecauqwrzert.example` (09:49:04, 27) |
| Fri 21 Nov, 09:53 IST–13:55 IST | 13 | 17 | 221 | `ijskfrgluefp.example` (09:53:50, 13) |

\* 27×31 = 837 burst NXDOMAIN queries plus one unrelated one-off typo
(`www.gaonprotal.example`, 14:49:26, single query — not a burst member and not blocked).
Names are 10–16 character random labels, never seen before or after their day, and every DGA
domain was queried only by `HQ-LT-ACC07`. Activity stops after 21 Nov 13:55 IST (nothing on
22 Nov), but the laptop must still be treated as compromised. Findings `H-02`–`H-04` (one row
per day, domain = the name that resolved that day).

## H3 — DNS tunnelling: CONFIRMED on HQ-SRV-RPT01; nightly bookings CSV left the network

**Looked for:** very long random-looking labels, many unique sub-names under one domain,
unusual TXT volume from a device that normally asks for few names.

**Found:** `HQ-SRV-RPT01` (head-office reporting server, static 10.10.5.21) normally makes
only 44–60 queries/day (mostly `gcl.internal`, `timesource.example`, `osupdates.example`). On
**Saturday 21 Nov** it made 1,131 queries, of which 1,063 were to the single-host, unlisted
domain `cloudsync-backup.example`: one A lookup of the apex at 01:11:41 IST, then 1,062 TXT
queries from 01:12:03 to 02:35:17 IST (median gap 4.7 s), every TXT answer the string `"ok"`.
Full qnames reach 151 characters with labels up to 56 characters (7 labels), e.g. two long
data labels, then a zero-padded sequence label `00000`…`01038`, then `k7q2.t.cloudsync-backup.example`;
a final `end.01038.…` query closes the session. Reassembling the 1,039 sequenced chunks offline
(22 TXT queries are retransmissions of an earlier chunk; no sequence numbers are missing) and
Base32-decoding gives 72,677 bytes: a 20-byte `<name>.csv` label fused to a **72,657-byte CSV
payload with 1,200 data rows** and 8 columns (`booking_id, travel_date, route, coach, seat,
fare_inr, channel, passenger_ref`), travel dates covering 2026-11-01 to 2026-11-30 — i.e. a
full-month bookings export, including journeys after the exfiltration date. Per the rules of
engagement no decoded rows are published here; `python3 measure_tunnel.py` re-derives these
aggregates in memory only. Timing note: the monthly server patch window (CHG-2026-123) ran
00:30–01:00 IST that night and all servers were restarted by 00:58; the tunnel starts 13
minutes later, so patch-window access/accounts should be part of the investigation.
Finding `H-05` (`bytes_decoded=72677`).

## H4 — Rare/new single-device domains: CONFIRMED as attack precursors

**Looked for:** registered domains asked for by exactly one device all week, especially
look-alikes of our own name or visits just before other strange behaviour on the same device.

| Time (IST) | Device | Domain | Queries | Why it matters |
| --- | --- | --- | ---: |---|
| 17 Nov 14:18:52–14:18:53 | `BGM-CTR-02` | `ghatpaht-refunds.example` (+ `www.`) | 2 | Transposed-letter look-alike of `ghatpath.example`; only host ever; 6 min 15 s before first beacon |
| 17 Nov 14:20:31 | `BGM-CTR-02` | `dl.quickfile-share.example` | 1 | Download-style name; only host ever; 4 min 36 s before first beacon |
| 19 Nov 09:58:14 | `HQ-LT-ACC07` | `invoice-viewer-pro.example` (+ `cdn.`) | 2 | Both names resolve; only host ever; 3 min 49 s before first DGA burst |

The pattern on both PCs is the same: a one-off visit to an unlisted single-device domain
minutes before sustained malicious DNS behaviour starts on that device. Treat the two
precursor domains per incident as the likely initial-access lures (phishing/download pages)
and image those devices looking for the visited content and any installer artefacts.
Findings `H-06`–`H-08`. (`cdn-mirror-sync.example` and `cloudsync-backup.example` are also
single-host domains, but they are already reported under H1/H3.)

## Timelines (IST) for the compromised devices

### BGM-CTR-02 — Belagavi ticket counter PC (DHCP)

- **Tue 17 Nov 14:18:52** — looks up look-alike `ghatpaht-refunds.example` (then `www.` at 14:18:53).
- **Tue 17 Nov 14:20:31** — looks up `dl.quickfile-share.example`.
- **Tue 17 Nov 14:25:07** — first `status.cdn-mirror-sync.example` beacon; repeats ~every 5 min day and night (116 that day).
- **18–19 Nov** — 291 / 289 beacons per day; counter PC also still does normal work (`ghatpath.example`, `avshield.example`, …).
- **Fri 20 Nov 06:05:10 → 06:15:55** — beacon gap spans the 06:10 restart (CHG-2026-121) and DHCP change 10.23.0.42 → 10.23.0.57; beacons resume and continue (288 that day).
- **21–22 Nov** — 289 beacons/day; last seen 22 Nov 23:59:12, i.e. still active at week end.

### HQ-LT-ACC07 — Accounts laptop (DHCP, IP changes daily)

- **Mon 16 – Tue 17 Nov** — normal low-volume use on 10.10.1.189 (2 isolated NXDOMAIN typos on 16 Nov by anyone's standards).
- **Wed 19 Nov 09:58:14** — `invoice-viewer-pro.example` + `cdn.invoice-viewer-pro.example` (10.10.1.37).
- **Wed 19 Nov 10:02:03–18:01:50** — 25 DGA bursts (23 NX + `bzd4oepvbncride.example` resolving each time).
- **Thu 20 Nov 09:49:00–18:28:19** — 27 DGA bursts (31 NX + `vxecauqwrzert.example`) on 10.10.1.112.
- **Fri 21 Nov 09:53:48–13:55:35** — 13 DGA bursts (17 NX + `ijskfrgluefp.example`) on 10.10.1.64.
- **Sat 22 Nov** — no DGA queries in logs; laptop still to be treated as compromised.

### HQ-SRV-RPT01 — Reporting server (static 10.10.5.21)

- **16–20 Nov** — baseline 44–60 queries/day; no `cloudsync-backup.example` queries at all.
- **Sat 21 Nov 00:30–00:58** — monthly patch window, server restarted (CHG-2026-123).
- **Sat 21 Nov 01:11:41** — single A lookup of `cloudsync-backup.example` apex.
- **Sat 21 Nov 01:12:03–02:35:13** — 1,062 TXT tunnel queries (sequences 00000–01038, 22 retransmissions), every answer `"ok"`.
- **Sat 21 Nov 02:35:17** — `end.01038.…` closing query; no further tunnel activity, and none on 22 Nov.

## What data left the network

Only H3 demonstrably moved bulk data: from `HQ-SRV-RPT01` between **2026-11-21 01:11:41 and
02:35:17 IST**, **72,657 bytes of CSV payload** (72,677 bytes including the 20-byte filename
label) encoding **1,200 booking rows** (booking reference, travel date, route, coach, seat,
fare, channel, passenger reference; travel dates 1–30 Nov 2026). The H1 beacon qnames are
constant and carry no data labels; the H2 DGA qnames are algorithm-generated trial names. In
both cases the *answers* could still carry instructions: HQ logs show answers (the DGA
resolving names answered with documentation-range addresses; tunnel TXT answers were `"ok"`),
but depot logs store only `ancount`, so BGM-CTR-02's responses cannot be assessed here.

## Benign look-alikes ruled out (and why)

| Pattern | Volume | Why it is normal here |
| --- | ---: |---|
| `*-KSK-01` kiosks → `api.ghatpath.example` every 300 s, 05:00–23:30 only (H1 look-alike) | 6,216 (1,554 × 4) | Documented heartbeat in `known_services.csv`; CHG-2026-109 moved 10 min → 5 min on 12 Nov. No night queries, unlike the beacon. |
| All 7 printers → `wpad.gcl.internal` every ~900 s, NXDOMAIN (H2 look-alike) | 4,698 | One repeated name, not many distinct names; known misconfiguration INC-2291 in `known_services.csv`. Distinct-NX count per bucket = 1. |
| `ALL` → `<32-hex>.rep.avshield.example` TXT (H3 look-alike) | 8,996 TXT of 10,326 `avshield.example` queries | Documented antivirus reputation checks on 66 Windows hosts, a few per hour each; labels fixed at 32 hex chars vs 56-char tunnel labels under one unknown domain from one server. |
| `*-NVR-01` recorders → `camvault.example` (H1 look-alike) | 1,456 | Documented CCTV check-ins: `cloud.` every 30 min + `time.` every 6 h, only the 4 recorders. |
| `HQ-SRV-FILE01` → `vaultbox.example` (H4 look-alike: single host, 574 queries) | 574 | Listed for this server in `known_services.csv`; hourly check near minute :05 plus 01:00–04:00 nightly upload matches the observed hour profile (82/day). |
| `HQ-SRV-BKG01/02` → `sahyapay.example` from 18 Nov 11:20 (H4 look-alike: new domain, 2 hosts) | 744 | CHG-2026-118 put the new payment partner live 18 Nov 11:00 IST on exactly these servers; `paysetu.example` continues for refunds as documented. |
| `ALL` → `<8-hex>.img.fastcdn.example` (H3 look-alike) | 11,179 of 17,479 | Documented CDN image names, 8-char labels, A queries from 66 hosts — short labels, many hosts, wrong record type for tunnelling. |

Residual risk to note: each benign pattern is only safe *as described* (right hosts, right
qname, right schedule/volume). Domain-only allow-listing would let an attacker hide inside
e.g. `avshield.example`; keep the allow-list behaviour-specific (see recommendations).

## Problems in the logs themselves, and how each was handled

- **Time zones differ by source.** HQ log is UTC (`Z`), depot log is IST with no marker, DHCP
  leases are UTC, change log is IST. Handled by parsing HQ as UTC and *attaching* IST to depot
  lines (a depot `06:10:00` is IST = 00:40:00 UTC, not the other way round), then converting
  everything to IST for reporting. Getting this wrong would shift depot findings by 5½ hours.
- **Exact duplicate lines.** 57 extra copies in the depot log, all in the 19 Nov 11:00 hour
  chunk (replayed lines, various hosts); HQ had none. Removed before all counting (brief
  requirement); raw counts are shown in the Method table so the effect is auditable.
- **Damaged lines.** 2 depot lines set aside and counted: one truncated after `qname=` (19 Nov
  07:15:02, client 10.22.0.42) and one with blank qtype/qname (`SERVFAIL`, 21 Nov 20:02:44,
  client 10.24.0.43). HQ had 0 damaged lines. Neither touches any finding.
- **Name casing.** The depot appliance logs qnames exactly as sent (e.g. `API.GHATPATH.EXAMPLE`);
  names were lower-cased and trailing dots stripped before grouping, per DNS case-insensitivity.
- **DHCP churn / IP reuse.** Counter PCs and laptops change addresses; addresses are reused by
  other devices later in the week. Handled by attributing every record through
  `Leases.host_at()` at query time (0 unattributed), never by IP alone — decisive for
  `BGM-CTR-02` across its restart and for `HQ-LT-ACC07` across its four daily addresses.
- **Gaps.** After merging both resolvers the largest silence anywhere in the week is 302 s
  (21 Nov 04:27:57 → 04:33:00 IST); there is no missing-data hole to explain away any hypothesis.
- **Missing fields by resolver.** Depot lines carry `ancount` but not the answers themselves;
  HQ lines carry answers (empty on NXDOMAIN). Findings therefore never claim depot answer
  contents that are not in the data.

## Recommendations

**Do now (in order):**

1. Isolate `BGM-CTR-02`, `HQ-LT-ACC07` and `HQ-SRV-RPT01` from the network; preserve disk/memory
   images and the raw logs before any rebuild. Do not "fix" BGM-CTR-02 with another restart —
   the Friday restart already proved persistence.
2. Block the 79 domains in `blocklist.txt` at both resolvers (priority: the 5
   infrastructure/precursor domains and the 3 resolving DGA domains named in the file header).
   Future DGA names will differ, so blocking is containment, not the cure — keep rule H2 running.
3. Hunt beyond DNS: on `BGM-CTR-02` for artefacts of the `ghatpaht-refunds.example` /
   `quickfile-share.example` visits and a persistence mechanism; on `HQ-LT-ACC07` for the
   `invoice-viewer-pro.example` lure (mail/browser) and DGA implant; on `HQ-SRV-RPT01` for how
   the bookings export was staged and who/what had access during the 21 Nov patch window.
4. Treat the exfiltrated bookings file as disclosed: assess passenger-data notification duties,
   rotate credentials/tokens used by the Accounts user and by/reporting services on
   `HQ-SRV-RPT01`, and check booking servers (`HQ-SRV-BKG01/02`) and `HQ-SRV-FILE01` for any
   shared-credential fallout. (This report recommends; it does not change anything.)
5. Re-image/rebuild the three devices from known-good media rather than cleaning in place, then
   watch them under the `detections.md` rules for at least a week.

**Log/configure so the next hunt is easier:**

- Log the depot resolver in the same format as HQ (UTC ISO-8601 timestamps, full answers), and
  NTP-sync both resolvers; mixed IST/UTC-naive logs are the easiest way to misplace an incident
  by 5½ hours.
- Add fixed-length fields/validation to depot logging (the 2 damaged lines), and deduplicate at
  export time (the 57 replayed lines) with the duplicate count stated on the export.
- Keep DHCP lease history online for at least the log-retention period — attribution depended on it.
- Ship both resolvers' logs to one place daily and run `detections.md` H1–H3 every night;
  alert on per-host TXT volume and NXDOMAIN distinct-count, not just on known-bad domains.
- Make allow-list entries behaviour-specific (host + qname + schedule/volume, as
  `known_services.csv` already describes) and re-approve them after changes like
  CHG-2026-109/118/123, which currently have to be applied by hand in analysis.
- Restrict server egress DNS: reporting/file servers should only reach an explicit allow-list
  of domains; a reporting server has no business doing 1,062 TXT queries to a new domain at 01:12.

## Reproducibility

From a fresh copy of this repository: `python3 starter/test_dnshunt.py -v` (8 tests),
`python3 starter/first_look.py` (overview), `python3 hunt_analysis.py` (clean-table load report
and H1–H4 candidate measurements), `python3 detections_run.py` (H1/H2/H3 alert counts),
`python3 measure_tunnel.py` (tunnel byte/row aggregates only), and
`python3 tools/check_hunt.py findings.csv blocklist.txt` (format checker). All `findings.csv`
rows are verbatim from these outputs; `blocklist.txt` domains were generated from the logs
(the 74 DGA domains queried once per burst on 19–21 Nov plus the 5 infrastructure/precursor
domains), so the blocklist can be regenerated rather than trusted.
