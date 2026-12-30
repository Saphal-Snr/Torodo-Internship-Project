# Task 2: Quarterly User Access Review — Ghatpath Coach Lines (fictional)

Quarterly user access review for the review date **30 November 2026**, carried out under
`policy/ACCESS-POLICY.md` v1.3. The one-page certificate submission (title, leaver/expired
table and message to the IT team) is in **`SUBMISSION.md`**.

## Files

| File | What it is |
| --- | --- |
| `SUBMISSION.md` | One-page submission: title "Task 2: Quarterly User Access Review", the leaver/expired-enabled table (person, system, problem, what to do) and the friendly message to the IT team naming the most urgent point |
| `findings.csv` | All 48 findings in the §9 format (`finding_id,finding_type,rule_ref,system,account,person_id,evidence,severity,action`) |
| `identity_map.csv` | All 261 accounts (117 directory, 98 booking_console, 16 finance, 30 vpn), each matched to a person or marked `non_person` / `unmatched`, with `matched_by` |
| `ESCALATION.md` | Memo to the security lead on the post-exit activity (Aarti Deshpande — directory + VPN; Ashwini Ghorpade — Booking Console), with exact times in IST, log details and the §8 immediate steps |
| `ACCESS-REVIEW-REPORT.md` | Review report from `templates/report-outline.md`: counts table (matching `findings.csv`), top three risks, role-matrix problems, data problems, method and limits |
| `review.py` | The Python (standard library only) script that reproduces `findings.csv` and `identity_map.csv` from the kit files |
| `exports/`, `hr/`, `policy/`, `templates/`, `tools/` | The review kit files, in their original folder layout |
| `tools/check_findings.py` | The kit's shape checker for `findings.csv` |

## Headline results

48 findings: 3 POST_EXIT_ACTIVITY (Critical), 9 LEAVER_ENABLED, 3 CONTRACTOR_EXPIRED,
6 SOD_CONFLICT, 4 UNMATCHED_ACCOUNT (all High), 8 EXCESS_ROLE, 3 UNREGISTERED_SERVICE,
1 ORPHANED_OWNER (all Medium), and 11 DORMANT (Low).

Most urgent: **Aarti Deshpande (GCL-0181, exit_date 2026-11-14)** — directory logon
`2026-11-21T16:41:07Z` = 2026-11-21 22:11:07 IST, and VPN sessions VS100227
(start 2026-11-15 00:35:33 IST) and VS100247 (start 2026-11-21 22:10:12 IST), both from
192.0.2.201. See `ESCALATION.md`.

## How to repeat this review

Requirements: Python 3.9 or newer (standard library only; nothing to install).

From this folder run:

```bash
python3 review.py
python3 tools/check_findings.py findings.csv
```

`review.py` reads `hr/`, `exports/` and `policy/`, applies the Access Policy
(current record = latest `join_date`; "enabled" per §4 — including `Locked` Booking
accounts; matching order in §6; AR-1 to AR-8 and SOD-1 to SOD-4 with the §7 precedence
rules; all timestamps converted to IST before comparison with HR dates), and writes
`findings.csv` and `identity_map.csv`. It also prints a count summary (25 current
leavers, 3 expired contractors, 48 findings). Re-running it reproduces both CSV files
exactly. `tools/check_findings.py` is run as in the kit instructions
(`python tools/check_findings.py findings.csv` from the kit folder).

## Checker output

Output of `python3 tools/check_findings.py findings.csv` on the submitted `findings.csv`:

```
PASS  file is UTF-8
PASS  header is exactly: finding_id,finding_type,rule_ref,system,account,person_id,evidence,severity,action
PASS  file has finding rows (48)
PASS  every row has 9 columns
PASS  every finding_id looks like F-001
PASS  finding_id values are unique
PASS  finding_type is one of the 9 codes
PASS  rule_ref matches the finding_type
PASS  severity matches the finding_type
PASS  system is one of the allowed names
PASS  SOD-4 rows use system booking_console+finance
PASS  every account exists in the export of that system (exact spelling)
PASS  every person_id exists in hr_roster.csv or contractors.csv
PASS  person_id is filled in where the policy needs it
PASS  no duplicate findings for the same rule and account
PASS  every row has evidence
PASS  every row has an action

Your counts by finding_type (for your report, not a score):
  LEAVER_ENABLED         9
  POST_EXIT_ACTIVITY     3
  CONTRACTOR_EXPIRED     3
  EXCESS_ROLE            8
  DORMANT                11
  UNMATCHED_ACCOUNT      4
  UNREGISTERED_SERVICE   3
  ORPHANED_OWNER         1
  SOD_CONFLICT           6

17 PASS, 0 FAIL
```

## Publishing / submitting

Publish this folder as a public GitHub repository named `ghatpath-access-review`
(or a Google Drive folder shared as "Anyone with the link can view"), open the link
in a private/incognito window to confirm it opens without signing in, and paste that
one link into Task 2 on the Torodo dashboard.
