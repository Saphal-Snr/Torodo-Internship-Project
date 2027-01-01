# Detection rules for Task 3 (replay on hunt week 16–22 Nov 2026)

These rules are written to run nightly against the previous 24 hours / trailing 7 days of
resolver logs from both `dns-hq` and `dns-depots`. Every rule first (1) removes exact duplicate
log lines, (2) normalises query names to lower case without a trailing dot, (3) converts depot
IST timestamps and HQ UTC timestamps to timezone-aware times, and (4) replaces the client IP
with the hostname from `network/assets.csv` + `network/dhcp_leases.csv` at that moment.
The allow-list is `network/known_services.csv`, applied by registered domain **and** expected
behaviour. Each rule below was replayed on this week's 120,605 deduped records with
`python3 detections_run.py`.

| Rule | Weekly replay alerts | Devices | False alarms after allow-list |
| --- | ---: | --- | ---: |
| H1 regular beaconing | 1 host/domain pair | `BGM-CTR-02` → `cdn-mirror-sync.example` | 0 |
| H2 DGA NXDOMAIN bursts | 65 ten-minute buckets | `HQ-LT-ACC07` only | 0 |
| H3 DNS tunnelling | 1 host/domain/day | `HQ-SRV-RPT01` → `cloudsync-backup.example` on 21 Nov | 0 |

## H1 — Regular beaconing to the same registered domain

**Logic in plain words.** For each hostname + registered-domain pair, look at the gaps between
successive queries. Malware call-home traffic has many queries, lasts more than a day, and the
gaps are almost equal even though they are not perfectly exact.

**Thresholds (trailing 7 days, run nightly):**

- at least 100 queries for the hostname/domain pair;
- first-to-last span at least 24 hours;
- median gap between 100 s and 1,000 s;
- regularity: population standard deviation of gaps ÷ median gap < 0.25.

**Allow-list.** Skip every registered domain in `known_services.csv` (`ghatpath.example`,
`gcl.internal`, `camvault.example`, `vaultbox.example`, `avshield.example`, etc.). This matters:
without the allow-list the rule also fires on the seven printers' repeated
`wpad.gcl.internal` NXDOMAIN lookups (8 alerts total: 1 true positive + 7 printer false alarms).
With the allow-list: **1 alert, 0 false alarms** — `BGM-CTR-02` → `cdn-mirror-sync.example`,
1,562 queries, median gap 297.1 s, gap CV 0.092.

```python
# detections_run.py (H1 part, simplified)
for (host, domain), events in group_by(hostname, registered_domain):
    if domain in KNOWN_SERVICES:            # allow-list
        continue
    if len(events) < 100: continue
    if events[-1].ts - events[0].ts < 24*3600: continue
    gaps = diffs(events.ts)
    med = median(gaps)
    if 100 <= med <= 1000 and pstdev(gaps) / med < 0.25:
        alert(host, domain, len(events), med)
```

Tuning note: allow-list by expected hostname + qname + schedule, not by domain alone, or an
attacker could hide inside a known vendor domain. The kiosk heartbeat is on the allow-list via
`ghatpath.example`/`*-KSK-01`; the printer `wpad` pattern is on the allow-list via `gcl.internal`
+ INC-2291.

## H2 — DGA: bursts of many different NXDOMAIN names from one device

**Logic in plain words.** Count, per hostname and per 10-minute clock bucket, how many
**distinct** registered domains returned `NXDOMAIN`. Normal typos are one-offs; a domain
generation algorithm tries a whole list of invented names in seconds, and usually one name in
the list resolves.

**Thresholds:**

- bucket = hostname × 10-minute window (IST-aligned);
- alert when distinct NXDOMAIN registered domains in the bucket ≥ 10;
- attach the resolving names queried by the same host in the same minutes as context.

**Allow-list.** Exclude `known_services.csv` domains and internal names from the distinct
count. The printers never alert anyway: they repeat one name (`wpad.gcl.internal`) so their
distinct count is 1, not ≥10.

**Weekly replay:** **65 alerts, 0 false alarms, all `HQ-LT-ACC07`** — 25 buckets on 19 Nov
(23 distinct NX names each), 27 on 20 Nov (31 each), 13 on 21 Nov (17 each), repeating roughly
every 20 minutes with one resolving DGA domain per day (`bzd4oepvbncride.example`,
`vxecauqwrzert.example`, `ijskfrgluefp.example`). The re-imaged Accounts laptops
`HQ-LT-ACC01`–`HQ-LT-ACC03` produced only 1–2 NXDOMAIN typos all week and never alert.

```python
# detections_run.py (H2 part, simplified)
for host, bucket10min, events in group_by(hostname, floor10(ts)):
    nx_domains = {registered_domain(e.qname) for e in events
                  if e.rcode == "NXDOMAIN" and registered_domain(e.qname) not in KNOWN}
    if len(nx_domains) >= 10:
        alert(host, bucket10min, len(nx_domains))
```

## H3 — DNS tunnelling: long unique TXT labels under one domain

**Logic in plain words.** Per hostname + registered domain + IST day, look at TXT queries only.
Tunnelling packs data into many long, never-repeated sub-labels; legitimate heavy TXT users in
this network (the antivirus reputation service) use short fixed-length labels.

**Thresholds:**

- at least 100 TXT queries in the day for the hostname/domain;
- at least 100 distinct qnames;
- longest single label at least 40 characters.

**Allow-list.** Skip `known_services.csv` domains. `avshield.example` is allow-listed and also
fails the thresholds on its own merits: its reputation labels are exactly 32 hex characters
(max label 32 < 40) spread a few per hour across 66 hosts. `fastcdn.example` image names are
8-character labels and are not TXT, so they never approach the thresholds.

**Weekly replay:** **1 alert, 0 false alarms** — `HQ-SRV-RPT01` → `cloudsync-backup.example`
on 2026-11-21: 1,062 TXT queries, 1,040 distinct TXT qnames, max label 56 characters, full
qnames up to 151 characters. The rule fires with or without the allow-list; the tunnel domain
is not a known service.

```python
# detections_run.py (H3 part, simplified)
for (host, domain, day), events in group_by(hostname, registered_domain, ist_day):
    if domain in KNOWN_SERVICES:            # allow-list
        continue
    txt = [e for e in events if e.qtype == "TXT"]
    distinct = {normalise(e.qname) for e in txt}
    max_label = max(len(label) for e in txt for label in e.qname.split("."))
    if len(txt) >= 100 and len(distinct) >= 100 and max_label >= 40:
        alert(host, domain, day, len(txt), len(distinct), max_label)
```

## False-alarm accounting

"False alarm" above means an alert whose behaviour is fully explained by `known_services.csv`
or `change_log.csv`. On this week's replay the allow-listed rules produce no unexplained
alerts. The one instructive near-miss is H1 without its allow-list (7 printer alerts on
`wpad.gcl.internal`, INC-2291), which is why the allow-list — and its hostname/qname/schedule
detail in `known_services.csv` — must be maintained as carefully as the rules themselves.
Thresholds were chosen from the separation in this data (DGA buckets 17–31 distinct NX names
vs ≤2 typos/day on clean hosts; tunnel labels 56 chars vs 32 for antivirus and 8 for the CDN),
so they should be re-checked after any major service change rather than treated as universal.
