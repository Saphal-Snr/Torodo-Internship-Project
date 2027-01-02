# Task 4: SBOM Vulnerability Triage Tool

## Summary first (urgent items)

- **7 P1 findings need action this week** (due 2026-12-08, two already overdue): booking-web `bha-crypt`, `kav-parse`, `pex-auth`; payments-adapter `fen-pay`, `nargzip`, `rav-mime` (no safe target yet); kiosk-firmware `libpolsql`. See `REMEDIATION-PLAN.md` §2.
- **103 actionable findings** in total (P1 7 · P2 30 · P3 49 · P4 17); 7 are already overdue. Two findings are validly NOT_AFFECTED by VEX; one VEX statement is invalid (`pex-auth`).
- **4 tickets to close** (`out/tickets_to_close.csv`): one withdrawn advisory, one VEX not-affected, two no longer present.
- **Checks:** 40 unit tests pass (16 starter + 24 new); `tools/check_outputs.py` reports **17 PASS, 0 FAIL** (pasted below).

Plan date: **2026-12-01**. The tool reads only the kit files offline and recommends
upgrades/deadlines; it changes nothing on any real system.

## How to run

Requirements: Python 3.10+ (standard library only). From the repository root (the folder
that contains `assets.csv`, `sboms/`, `advisories/`, `vex/`, `tickets/`, `registry/`,
`tools/`, `triage.py` and `vulntriage/`):

```bash
python -m unittest discover -s tests -v
python triage.py --kit . --out out
python tools/check_outputs.py --out out --kit .
```

Outputs: `out/findings.csv`, `out/tickets_to_close.csv`, `out/upgrade_plan.csv`,
`out/summary.json`. If you delete `out/` and rerun, the regenerated files are identical.

**GitHub Actions:** this folder lives inside the `Torodo-Internship-Project`
repository, so the workflow file is at that repo’s root —
`.github/workflows/vuln-triage-ci.yml` — and it runs with its working directory
set to this `ghatpath-vuln-triage` folder. Actions tab (filter by the
“vuln-triage” workflow):
https://github.com/Saphal-Snr/Torodo-Internship-Project/actions
The workflow runs the unit tests, the pipeline, the checker and an “outputs up to date”
step (`git diff --exit-code -- ghatpath-vuln-triage/out/`), so always rerun the pipeline
and commit `out/` together with code changes. A standalone copy of the workflow for a
root-level checkout is kept at `.github/workflows/ci.yml` inside this folder.

## Deliverables

- `vulntriage/` + `triage.py` + `tests/` — finished tool; 16 starter tests (unweakened) + 24 new tests in `tests/test_pipeline.py`.
- Repo-root `.github/workflows/vuln-triage-ci.yml` — CI (tests → pipeline → checker → outputs-up-to-date), working directory `ghatpath-vuln-triage/` (standalone copy: `.github/workflows/ci.yml` in this folder).
- `out/` — `findings.csv` (105 rows), `tickets_to_close.csv` (4 rows), `upgrade_plan.csv` (93 rows), `summary.json`.
- `REMEDIATION-PLAN.md` — P1s first, then per owner team grouped by upgrade, with targets and due dates.
- `EXEC-SUMMARY.md` — one page for the managing director (280 words, no vectors/purls).
- `DESIGN.md` — the four planted starter bugs (file, effect, catching test), policy interpretations, limits.
- `SUBMISSION.md` — certificate-step tick-off (short version steps 1–8) pointing at the evidence above.
- Kit data at the original paths (`assets.csv`, `sboms/`, `advisories/`, `vex/`, `tickets/`, `registry/`, `tools/`, `VULN-POLICY.md`, `VERSION-RULES.md`) so the repo clones and reruns as-is. The original kit README is kept as `KIT-README.md`.

Key numbers (plan date 2026-12-01): 315 unique components (2 unversioned); 189 advisory
groups (13 withdrawn skipped); 105 findings = 103 actionable + 2 not-affected;
invalid VEX statements 1; overdue 7.

## Pasted checker output (`python tools/check_outputs.py --out out --kit .`)

```text
[PASS] 1. out/ has findings.csv, tickets_to_close.csv, upgrade_plan.csv, summary.json
[PASS] 2. findings.csv has exactly the policy header
[PASS] 3. findings.csv uses only allowed values
[PASS] 4. app, exposure and criticality agree with assets.csv
[PASS] 5. advisory_id and aliases are known IDs, aliases sorted, primary ID is OPA when the group has one
[PASS] 6. cvss_score has one decimal and matches severity_band (empty score -> high)
[PASS] 7. NOT_AFFECTED rows (and only they) have priority '-', no dates and vex_status not_affected
[PASS] 8. ticket_action, ticket_id, first_detected, due_date (SLA) and overdue agree with each other and the tickets file
[PASS] 9. every installed_version appears in that app's SBOM
[PASS] 10. findings.csv has no duplicate app+component+version+advisory rows
[PASS] 11. findings.csv is sorted by app, component, installed_version, advisory_id
[PASS] 12. upgrade_plan.csv has exactly the policy header
[PASS] 13. upgrade_plan.csv: one row per actionable component, targets exist in the registry, counts agree
[PASS] 14. tickets_to_close.csv: header, known open/risk_accepted tickets, allowed reasons, none still actionable
[PASS] 15. summary.json is valid JSON with exactly the policy keys
[PASS] 16. summary.json counts agree with findings.csv and tickets_to_close.csv
[PASS] 17. components_total, advisories_loaded, withdrawn_skipped and unversioned_components are well-formed

17 PASS, 0 FAIL
```

Unit tests: `python -m unittest discover -s tests -v` → `Ran 40 tests ... OK`.

Data notice: all data is synthetic and fictional (Ghatpath Coach Lines, `jsreg`/`pyreg`/
`osdeb` ecosystems, OPA-/SEC- IDs). The tool makes no network calls and looks nothing up.
