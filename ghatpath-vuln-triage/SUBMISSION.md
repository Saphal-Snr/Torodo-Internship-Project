# Task 4: SBOM Vulnerability Triage Tool

## Certificate steps (START-HERE-3), in order

1. **Find the parts.** Open `sboms/booking-web.cdx.json`: parts are the `components[]`
   entries (each with `name`, `version`, `purl`). Parts can also be nested inside other
   parts (`components` inside a component) — the finished loader reads those too (14
   nested listings in booking-web).
2. **Print all parts + versions.** `python3 list_parts.py` prints every listing for
   booking-web and booking-api (74 top-level / 88 with nested for booking-web; 47 for
   booking-api). The same data, de-duplicated, is the 315 unique components in
   `out/summary.json` (`components_total`).
3. **Load the holes.** `advisories/opa-feed.json` holds 181 advisory records;
   `advisories/sec-bulletins.csv` holds 17. `vulntriage/feeds.py` loads both and
   groups OPA/SEC records into 189 alias groups (13 withdrawn groups skipped).
4. **Compare versions correctly.** `vulntriage/versions.py` implements the three kit
   rules (SemVer-like `jsreg`, PEP 440 subset `pyreg`, Debian `osdeb`). It proves
   **1.10.0 > 1.9.3** (components compared as numbers, 10 > 9), passes all 63 vectors
   in `tests/data/version_vectors.csv` both ways (`test_versions`), and includes the
   six pairs from the brief: jsreg 1.10.0 vs 1.9.3, pyreg 1.10 vs 1.9, pyreg
   1.0a1 < 1.0, osdeb `1:2.4.1-3 > 2.6.0-1`, osdeb `1.0~rc1 < 1.0`,
   osdeb `1.21.2-2 < 1.21.2-3`.
5. **Find affected parts.** `python triage.py --kit . --out out` writes program /
   part / version / why / fixed version for every hole: `out/findings.csv` (105 rows:
   103 actionable + 2 validly not-affected), with the suggested fixed version in
   `out/upgrade_plan.csv` (93 component upgrades).
6. **Order by the rules.** `findings.csv` priority applies the policy in order —
   actively exploited first (P1/P2 drivers), then internet/partner exposure, then
   severity, promotion (`poc`), and the mission-critical bump. The 7 P1s are listed
   in README §Summary and `REMEDIATION-PLAN.md` §2.
7. **First five.** The five earliest-due P1 upgrades (table below; full P1 table in
   the remediation plan).
8. **One-page manager text.** `EXEC-SUMMARY.md` — 280 words, no CVSS vectors, purls or
   jargon IDs; sections: where we stand, most urgent, overdue, decisions needed,
   next review.

## First five (in what order, to which version, who owns it, by when)

| # | App | Part | Update to | Owner | Deadline |
| --- | --- | --- | --- | --- | --- |
| 1 | payments-adapter | nargzip 2.4.2 | 2.5.0 | Payments team | 2026-08-28 (already overdue) |
| 2 | booking-web | kav-parse 2.4.0-rc.2 | 2.4.0 | Web team | 2026-11-09 (already overdue) |
| 3 | booking-web | bha-crypt 0.3.6 | 1.0.0 | Web team | 2026-12-08 |
| 4 | booking-web | pex-auth 4.1.0 | 4.1.2 | Web team | 2026-12-08 |
| 5 | kiosk-firmware | libpolsql 1.2.13-2+deb12u1 | 1.2.13-2+deb12u2 | Depot systems team | 2026-12-08 |

## Full-version extras (README-3 deliverables)

- Script: `triage.py` + `vulntriage/` package; run `python -m unittest discover -s tests -v`
  (**40 tests OK**: 16 starter + 24 new, incl. the 63-vector sweep both directions and
  the 315-component test).
- Outputs: `out/findings.csv`, `out/tickets_to_close.csv`, `out/upgrade_plan.csv`,
  `out/summary.json`; checker `python tools/check_outputs.py --out out --kit .` →
  **17 PASS, 0 FAIL** (pasted in README).
- Plans: `REMEDIATION-PLAN.md`, `EXEC-SUMMARY.md`, `DESIGN.md` (starter bugs + catching
  tests), and a working GitHub Actions workflow at the repo root
  (`.github/workflows/vuln-triage-ci.yml`, working directory `ghatpath-vuln-triage/`).
- Submit ONE public GitHub link to this repository, titled **“Task 4: SBOM Vulnerability
  Triage Tool”** (the H1 of the README).
