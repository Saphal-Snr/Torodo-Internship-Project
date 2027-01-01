# Task 3: Threat Hunt in DNS Logs

## Summary first (urgent items)

- **Isolate `BGM-CTR-02`, `HQ-LT-ACC07`, `HQ-SRV-RPT01`** — beaconing (H1), DGA (H2) and DNS tunnelling (H3) confirmed; see `HUNT-REPORT.md` timelines.
- **Bookings data exfiltrated from `HQ-SRV-RPT01`** on 21 Nov 01:11–02:35 IST: 72,657-byte CSV payload, 1,200 rows. Decoded rows are **not** in this repo; only aggregates (`measure_tunnel.py`).
- **Recommended blocks:** `blocklist.txt` (79 domains). **Daily detections:** `detections.md` (replay: H1 1 alert, H2 65 bucket alerts, H3 1 alert, 0 false alarms after allow-listing).
- **Validation:** starter tests 8/8 OK; format checker 18 PASS, 0 FAIL (pasted below).

Certificate steps 1–6 are ticked off with the counts and the 7-sentence main finding in
[`SUBMISSION.md`](SUBMISSION.md).

## Deliverables in this repo

- `findings.csv` — 14 rows (H-01–H-08 malicious across H1–H4; H-09–H-14 benign with reasons from the data, `known_services.csv` or `change_log.csv`).
- `blocklist.txt` — 79 registered domains to block at both resolvers (5 infrastructure/precursor + 74 DGA domains observed 19–21 Nov; no company/known-vendor domain).
- `detections.md` — H1/H2/H3 rules with thresholds, allow-lists, code and weekly replay alert/false-alarm counts.
- `HUNT-REPORT.md` — ≤5-line summary, one section per hypothesis, IST timelines per compromised device, exfiltrated-data description, benign look-alikes, log problems, recommendations.
- `SUBMISSION.md` — certificate sheet (steps 1–6 ticked, first-look one-liner, Top-20/Top-10, step-6 finding).
- `PROGRESS.md` — working tick-off and key measurements.
- Code: finished `starter/dnshunt.py`, plus `hunt_analysis.py`, `detections_run.py`, `measure_tunnel.py` (the scripts behind every number).

## How to run the hunt from a fresh copy

Requirements: Python 3.9+ (standard library only), run from the repository root where `logs/`
and `network/` live. No network access is needed or used; do not look up any name/IP from the
logs (see `HUNT-BRIEF.md` rules of engagement).

```bash
python3 starter/test_dnshunt.py -v          # helper tests (expect: Ran 8 tests / OK)
python3 starter/first_look.py               # overview: record counts, top domains/devices
python3 hunt_analysis.py                    # clean-table load report + H1-H4 measurements
python3 detections_run.py                   # H1/H2/H3 detection replay counts
python3 measure_tunnel.py                   # tunnel aggregates only (prints no decoded rows)
python3 tools/check_hunt.py findings.csv blocklist.txt   # format checker (expect: 0 FAIL)
```

Note on the HQ log: in this workspace the head-office log arrived as a CSV with the same
seven fields; it was converted row-for-row (82,834 rows, same timestamps/IPs/names/types/
rcodes/answers/resp_len) into the kit's `logs/dns-hq.jsonl.gz` so the kit tools and checker
run unchanged. `hunt_analysis.py` and `detections_run.py` read that `.jsonl.gz` (or an
unzipped `.jsonl`) and need no other input. The decoded tunnel payload is measured in memory
only and is never written to a file.

Method in one paragraph: exact duplicate lines removed and damaged lines counted/set aside;
names normalised (lower case, trailing dot stripped); HQ UTC converted to IST and depot IST
attached as IST; every record attributed to a hostname with `Leases.host_at()` (static assets
first, else half-open DHCP interval). Result: 120,605 records, 0 unattributed, window
2026-11-16 00:00:07 – 2026-11-22 23:59:48 IST.

## Pasted test output (`python3 starter/test_dnshunt.py -v`)

```text
test_entropy (__main__.TestComplete.test_entropy) ... ok
test_parse_hq_damaged (__main__.TestComplete.test_parse_hq_damaged) ... ok
test_parse_hq_ok (__main__.TestComplete.test_parse_hq_ok) ... ok
test_registered_domain (__main__.TestComplete.test_registered_domain) ... ok
test_host_at (__main__.TestYours.test_host_at) ... ok
test_normalise (__main__.TestYours.test_normalise) ... ok
test_parse_depot_damaged (__main__.TestYours.test_parse_depot_damaged) ... ok
test_parse_depot_ok (__main__.TestYours.test_parse_depot_ok) ... ok

----------------------------------------------------------------------
Ran 8 tests in 0.012s

OK
```

## Pasted checker output (`python3 tools/check_hunt.py findings.csv blocklist.txt`)

```text
PASS  findings.csv header is exactly: finding_id,hypothesis,verdict,hostname,domain,first_seen_ist,last_seen_ist,query_count,key_metric,evidence
PASS  every row has 10 columns
PASS  finding_id values look like H-01 and are unique
PASS  hypothesis is H1, H2, H3 or H4
PASS  every hypothesis has at least one row
PASS  verdict is malicious, benign or needs_follow_up
PASS  at least four benign rows (you have 6)
PASS  every hostname is in assets.csv (or a pattern/ALL that matches one)
PASS  domain is a registered domain such as fastcdn.example
PASS  first/last seen are YYYY-MM-DD HH:MM:SS, inside the hunt window, first <= last
PASS  query_count is a whole number above 0
PASS  key_metric looks like name=value
PASS  every row has evidence (20+ characters)
PASS  blocklist.txt has domains (79)
PASS  blocklist lines are lower-case registered domains ending in .example, no wildcards
PASS  blocklist has no duplicates
PASS  blocklist does not block a company or known-vendor domain
PASS  every blocked domain appears in the logs

18 PASS, 0 FAIL
```

Data notice: all data is synthetic and fictional (Ghatpath Coach Lines, `.example` domains,
documentation IP ranges). Work was done offline on the kit files only.
