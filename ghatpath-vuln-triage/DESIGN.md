# Design notes

## How to run

Python 3.10 or newer, standard library only, offline. From the repository root:

```bash
python -m unittest discover -s tests -v
python triage.py --kit . --out out
python tools/check_outputs.py --out out --kit .
```

`triage.py` reads `assets.csv`, `sboms/`, `advisories/`, `vex/`, `tickets/` and
`registry/` under the kit folder, and writes `out/findings.csv`,
`out/tickets_to_close.csv`, `out/upgrade_plan.csv` and `out/summary.json`.
The starter kit began with 11 passing and 5 failing/erroring tests; the finished
repository has 40 tests (16 starter + 24 new), all passing, and the checker reports
17 PASS, 0 FAIL.

## Starter bugs I found and fixed

The starter also had marked TODOs (the `pyreg`/`osdeb` comparators, `is_prerelease`
for `pyreg`/`osdeb`, `pyreg` name normalisation, `load_sec`, `alias_groups`, and the
whole `pipeline`); those are completions, not counted as planted bugs. The four
planted bugs in code that looked finished were:

| # | File / function | What was wrong | Effect on the results | Test that catches it |
| --- | --- | --- | --- | --- |
| 1 | `vulntriage/versions.py` — `semver_compare` | Pre-release identifiers that were both numeric were compared as text, so `beta.10 < beta.9`. | Wrong ordering inside ranges/fixed versions for `jsreg` pre-releases; the starter vectors failed on `3.0.0-beta.10 vs 3.0.0-beta.9` and `3.0.0-beta.2 vs 3.0.0-beta.11`. | Starter `test_versions.VersionVectors.test_jsreg`; also `test_pipeline.UpgradesBugsAndVersions.test_version_spot_checks`. |
| 2 | `vulntriage/purl.py` — `parse_purl` | It never dropped `?qualifiers` and never percent-decoded the version, so an `osdeb` epoch arrived as `1%3A8.4p1-5?arch=amd64...`. | Debian epoch versions could not be compared or matched; installed versions were wrong for every qualified purl. | Starter `test_purl.Purl.test_osdeb_epoch_and_qualifiers`. |
| 3 | `vulntriage/cvss.py` — `base_score` | It used Python `round()` instead of the CVSS v3.1 **Roundup** (ceil to one decimal, with the 100000-scaling floating-point correction). | Scores landing on a boundary came out 0.1 low (e.g. 8.7 instead of 8.8), which can change the severity band and therefore the priority. | Starter `test_cvss.Cvss.test_roundup`; also `test_pipeline.UpgradesBugsAndVersions.test_cvss_hand_checked_vector` (`AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H` = 9.0 by hand). |
| 4 | `vulntriage/sbom.py` — `load_components` | It only read the top-level `components` list and silently dropped components nested inside other components. | The component count came out below the kit’s 315 and nested parts were never matched — e.g. booking-web’s nested `fen-xml`, `tup-jwt` and `bha-pdf` findings were missing (nested `kel-log` is also one of the duplicate listings that must be counted once). | New `test_pipeline.UpgradesBugsAndVersions.test_nested_sbom_components_are_loaded` (synthetic 3-level SBOM) and `test_pipeline.KitIntegration.test_kit_component_count_is_315`. This bug was **not** caught by any starter test. |

After the fixes the tool reads exactly **315 unique components** (318 raw listings
minus the duplicated `kel-log` in booking-web, `abo-sms` in booking-api and
`libdapevent` in kiosk-firmware), including 2 unversioned components
(`booking-web:pol-cache`, `ops-dashboard:mor-uuid`).

Self-checks from the brief, answered by the finished code: `3.0.0-beta.10 >
3.0.0-beta.9`; `1:2.4.1-3 > 2.6.0-1` (epoch wins); the hand-worked vector above is 9.0;
for an `open` ticket `first_detected` is the ticket’s `opened_on`, so the SLA clock
does not restart and the finding can already be overdue at the plan date.

## Decisions where the policy was unclear

- **Alias groups with two records (OPA + SEC).** The policy says to use the primary
  record’s ranges and vector. I therefore match and score using only the primary
  (lowest `OPA-`, else lowest `SEC-`) record, even when the SEC alias row carries its
  own range. `advisories_loaded` counts alias **groups** (189), not feed records (198).
- **“Primary record” when the lowest OPA ID is alias-only.** This does not occur in
  the kit data (every group’s primary ID has a record; checked programmatically), so
  the pipeline falls back to the first record found in the group defensively.
- **Several VEX statements applying to one finding.** No finding in this data has more
  than one applicable statement. My precedence is: a valid `not_affected` wins, then an
  invalid `not_affected`, then `affected`, then `under_investigation`. The one valid
  statement that applies to no finding is ops-dashboard `quil-orm` (statement version
  0.7.5 vs installed 0.8.0 — different version, so it does not apply).
- **`invalid_vex_statements` counting.** The checker defines this as the number of
  findings whose `vex_status` is `invalid`; I count distinct findings (here 1:
  booking-web `pex-auth`), which equals the number of invalid statements that apply to
  a finding in this data.
- **`tickets_to_close.csv` advisory IDs.** Findings always carry the primary ID, but
  the close-list copies the ticket’s own `advisory_id` (e.g. an alias ID stays as
  written on the ticket), because that file is a list of tickets, not findings.
- **Sort order.** `findings.csv` is sorted by the policy’s columns as strings
  (app, component, installed version text, advisory ID), matching the checker;
  `upgrade_plan.csv` likewise, and `tickets_to_close.csv` by ticket ID.
- **Component identity for duplicates.** Two listings are the same component when
  app + ecosystem + normalised name match and the versions compare equal under
  `VERSION-RULES.md` (so `2.0`/`2.0.0` or a `+build` suffix do not double-count), not
  merely when the strings match.
- **Remediation-plan due dates (presentation only).** `upgrade_plan.csv` has no due
  column, so in `REMEDIATION-PLAN.md` an upgrade’s due date is the earliest due date
  among the findings it closes, or the exception end date when the only finding is
  under an active exception. The CSV outputs are unaffected by this choice.

## What I would change in the policy

I followed the policy exactly, including where I disagree: (1) a missing CVSS vector
defaults to band `high`, which can inflate priority for unscored advisories — I would
rather flag them “unscored, needs scoring” and review weekly; (2) priority rule 2 makes
any actively exploited critical finding P1 even on internal systems, while rule 1
needs internet/partner exposure — the two rules overlap in a way that hides which risk
driver mattered; (3) `target_version = none` for 12 components is operationally abrupt —
the policy could require a named owner and interim mitigation date in the output
instead of leaving it to the remediation plan.

## Limits

- Only the kit’s three fictional ecosystems (`jsreg`≈SemVer, `pyreg`≈PEP 440 subset,
  `osdeb`≈dpkg) and CycloneDX JSON SBOMs whose packages are identified by purl;
  components without a purl are skipped (none occur in this kit).
- Advisory ranges use the ecosystems’ comparators only; no ecosystem-specific range
  syntax beyond introduced/fixed/last_affected and explicit versions.
- CVSS v3.1 base score only (no temporal/environmental scoring), and the simplified
  OpenVEX statement shape used in `vex/`.
- The registry is the snapshot in `registry/releases.csv`; the tool never touches the
  network and cannot know about releases published after it.
- Upgrade targets are the lowest safe published version; installability, licences,
  breaking-change behaviour beyond the “major” flag, and deployment are out of scope.
