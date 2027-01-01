# Task 3 progress

## Summary (most urgent first)
- H1 beaconing CONFIRMED on BGM-CTR-02 → status.cdn-mirror-sync.example from Tue 17 Nov 2026
  14:25:07 IST, 1,562 deduped queries, median gap 297.1 s, continued after the Fri restart
  under a new IP. H4 look-alike ghatpaht-refunds.example visited minutes before it started.
- H2 DGA CONFIRMED on HQ-LT-ACC07: bursts every ~20 min on 19–21 Nov (23/31/17 NXDOMAIN
  names per burst, one resolving name per day), starting 3 min 49 s after a visit to
  invoice-viewer-pro.example. Re-imaged ACC01–ACC03 show no DGA pattern.
- H3 DNS tunnelling CONFIRMED on HQ-SRV-RPT01: 1,063 queries to cloudsync-backup.example,
  Sat 21 Nov 01:11:41–02:35:17 IST, carrying a 72,657-byte CSV payload (1,200 booking rows)
  in sequenced Base32 TXT labels. Aggregates only are reported; no decoded rows published.
- Both logs now loaded: 120,605 deduped records, 0 unattributed (HQ supplied as CSV in this
  workspace and converted row-for-row to logs/dns-hq.jsonl.gz, 82,834 rows).
- Deliverables written: findings.csv (14 rows, 6 benign), blocklist.txt (79 domains),
  detections.md (H1: 1 alert, H2: 65 bucket alerts, H3: 1 alert; 0 false alarms),
  HUNT-REPORT.md, SUBMISSION.md, README.md. Checker: 18 PASS, 0 FAIL. Tests: 8/8 OK.

## Tick-off
- [x] 1. Learn what DNS is — read HUNT-BRIEF.md + LOG-FORMATS.md
- [x] 2. Look at the log — first_look.py on both packed logs: 120,662 parsed records,
      2 damaged depot lines, 2026-11-16 00:00:07 to 2026-11-22 23:59:48 IST
- [x] 3. Count the questions — top 20 domains / top 10 devices in SUBMISSION.md step 3
      (raw first_look counts; deduped counts in HUNT-REPORT.md)
- [x] 4. Remove the normal ones — known_services.csv removed; single-host unknowns
      cdn-mirror-sync.example and cloudsync-backup.example stand out (SUBMISSION.md step 4)
- [x] 5. Look for strange things — H1 beaconing (BGM-CTR-02), H2 DGA (HQ-LT-ACC07),
      H3 long TXT tunnel labels (HQ-SRV-RPT01), H4 precursor visits before each start
- [x] 6. Write one finding — main 7-sentence finding in SUBMISSION.md step 6;
      full findings in findings.csv + HUNT-REPORT.md

## Key measurements (all IST, after dedupe)
- Clean table: HQ 82,834 used (0 damaged, 0 duplicates); depot 37,771 used of 37,830 raw
  lines (2 damaged, 57 exact duplicates removed, all in the 19 Nov 11:00 chunk).
- H1: BGM-CTR-02 median gap 297.1 s, CV 0.092, ~12 queries/hour including nights; survived
  Fri 20 Nov restart/IP change (10.23.0.42 → 10.23.0.57).
- H2: HQ-LT-ACC07 bursts 25× (19 Nov), 27× (20 Nov), 13× (21 Nov); resolving domains
  bzd4oepvbncride.example, vxecauqwrzert.example, ijskfrgluefp.example.
- H3: HQ-SRV-RPT01 sequences 00000–01038 (1,039 chunks, complete, 22 retransmissions);
  decoded 72,677 bytes total = 20-byte .csv label + 72,657-byte CSV, 1,200 rows.
- Benign explained: kiosk heartbeats (CHG-2026-109), printer wpad NXDOMAIN (INC-2291),
  avshield reputation TXT, camvault recorders, vaultbox FILE01, sahyapay (CHG-2026-118),
  fastcdn 8-hex image names.

## Starter TODOs completed (starter/dnshunt.py)
- parse_depot_line: IST-attached timestamps, key=value fields, answers=[] + ancount, damaged → None.
- normalise_qname: strip, lower-case, remove trailing dot.
- Leases.host_at: static assets first, else lease interval start <= ts < end (compared in UTC).
