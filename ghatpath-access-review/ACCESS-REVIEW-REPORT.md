# Q3 2026-27 User Access Review — Ghatpath Coach Lines (fictional)

Review date: **30 November 2026** (all exports taken 09:00 IST that morning) · Standard: `policy/ACCESS-POLICY.md` v1.3

## 1. Summary

I reconciled all **261 accounts** in the four system exports against the current HR and contractor records and raised **48 findings** in `findings.csv`: **3 Critical** (post-exit activity) and **22 High**. The security lead must act **today** on the post-exit activity in `ESCALATION.md` — escalate it as a possible incident, disable those accounts, keep the logs, and do not contact the former employees.

## 2. Findings by type and system

| finding_type | directory | booking_console | finance | vpn | booking_console+finance | Total |
| --- | --- | --- | --- | --- | --- | --- |
| POST_EXIT_ACTIVITY | 1 | 1 | 0 | 1 | 0 | 3 |
| LEAVER_ENABLED | 2 | 3 | 1 | 3 | 0 | 9 |
| CONTRACTOR_EXPIRED | 1 | 1 | 0 | 1 | 0 | 3 |
| EXCESS_ROLE | 0 | 4 | 3 | 1 | 0 | 8 |
| DORMANT | 6 | 2 | 1 | 2 | 0 | 11 |
| UNMATCHED_ACCOUNT | 1 | 1 | 1 | 1 | 0 | 4 |
| UNREGISTERED_SERVICE | 1 | 1 | 1 | 0 | 0 | 3 |
| ORPHANED_OWNER | 1 | 0 | 0 | 0 | 0 | 1 |
| SOD_CONFLICT | 0 | 2 | 2 | 0 | 2 | 6 |
| **Total** | **13** | **15** | **9** | **9** | **2** | **48** |

## 3. Top three risks

1. **Someone used a former employee's accounts after she left (Critical).** Aarti Deshpande's directory and VPN accounts were still enabled after her 14 November 2026 exit, with a directory logon on 21 November IST and two VPN sessions from a new IP (192.0.2.201) totalling over 1 billion bytes out. Ashwini Ghorpade logged into the Booking Console on 2 November IST, after her 31 October exit. For a coach operator this is the classic route to ticket/refund fraud and data theft — the accounts themselves are the evidence. *Fix today:* incident escalation, disable everything, preserve logs (see `ESCALATION.md`).
2. **Leavers and expired contractors can still sign in (High, 12 accounts).** Harshad Shaikh (left 16 Oct) still has an enabled Finance account (`payment_creator`) as well as directory and VPN access; Madhuri Gavade (left 30 Sep) still has VPN `admin`; Pallavi Hiremath's Booking login is `Locked` — which still counts as enabled because any user admin can unlock it in seconds — with `refund_initiator`; expired contractors Seema Pujari (CTR-04) and Kailas Sawant (CTR-12) are still enabled in directory/booking/VPN. A single missed leaver checklist therefore leaves payment, refund and remote-access doors open. *Fix:* disable within 1 working day, and make HR exit/contract-end trigger an automatic four-system disable checklist.
3. **One person can both request and approve money (High).** Rakesh Kamat can create *and* approve a supplier payment in Finance (SOD-1); two Booking Agent/Team Lead staff can raise *and* approve refunds (SOD-3); and, as §4 shows, the role matrix itself lets the Finance Manager maintain suppliers and approve payments to them (SOD-2) and lets Refunds Officers approve refunds and create the bank payment (SOD-4). For a business that pays suppliers from the bank and refunds passengers, these are direct fraud paths. *Fix:* remove one side of each pair (or record a signed exception with a compensating control), starting with the matrix rows in §4.

## 4. Problems in the role matrix itself

Three of the six segregation-of-duties findings come from the matrix, not from an individual admin error. In each case the person's actual roles match what the matrix allows for their job, yet the combination breaks a SoD rule:

- **SOD-2 — Finance Manager row gives both `vendor_master` and `payment_approver` in Finance.** Ganesh Naik (GCL-0013) holds both, exactly as the matrix allows. One person could add a fake supplier and approve payments to it.
- **SOD-4 — Refunds Officer row gives `refund_approver` in the Booking Console *and* `payment_creator` in Finance.** Both Refunds Officers hold both, exactly as the matrix allows: Aarti Bhosale (GCL-0053) and Madhuri Lokhande (GCL-0088). One person could approve a refund and create the bank payment for it.

The other three SoD findings are *not* matrix problems but excess roles on top of a correct matrix (each also has an AR-4 EXCESS_ROLE finding): Rakesh Kamat (Accounts Executive) has `payment_approver`, which the matrix does not allow him; Ashwini Jagtap (Call Centre Team Lead) has `refund_initiator`, which the matrix does not allow her; Manisha Mane (Booking Agent) has `refund_approver`, which the matrix does not allow her.

**Suggested change:** edit `role_matrix.csv` so that no single job-title row contains both sides of any SOD rule, and add that as a standing check whenever the matrix changes. Concretely: take either `vendor_master` or `payment_approver` out of the Finance Manager row (supplier-master maintenance and payment approval should sit with different people, or require a second approver); and take either `refund_approver` (Booking Console) or `payment_creator` (Finance) out of the Refunds Officer row (refund approval and refund payment creation should sit with different people).

## 5. Problems in the data

- **Two date formats in HR dates.** `hr/hr_roster.csv` mixes `01-03-2015` (GCL-0001 `join_date`) and `2021-05-08` (GCL-0003). I parsed both explicitly (values such as `15-11-2025` prove DD-MM-YYYY) rather than letting a spreadsheet guess.
- **Duplicate `employee_id`.** GCL-0060 (Komal Salunkhe) appears twice: a 2021 row with status `Left`, exit 2025-03-31, and a 2026-02-02 row with status `Active`. Per §3, the latest `join_date` row is current, so she is **not** a leaver — her correct IT Support Engineer roles raised no findings.
- **Four different time conventions, and IST boundaries matter.** Directory/Finance/VPN timestamps are UTC; Booking Console is IST day/month/year. Example traps handled: Booking `02/11/2026 10:12` for Ashwini Ghorpade is **2 November**, after her 31 October exit; Kavita Chougule's directory logon `2026-08-31T20:00:31Z` is 2026-09-01 01:30 IST (**not** dormant), while Lakshmi Mane's `2026-08-31T17:00:12Z` is 31 Aug 22:30 IST (**dormant**); Madhuri Gavade's VPN session `2026-09-30T18:10:04Z` is 23:40 IST on her exit day (**not** post-exit), while Aarti Deshpande's `2026-11-14T19:05:33Z` VPN session is 2026-11-15 00:35 IST (**post-exit**).
- **Status words differ per system.** `TRUE/FALSE` (directory), `Active/Locked/Disabled` (Booking, where **Locked counts as enabled** — Pallavi Hiremath AR-1, Smita Kore AR-5), `Y/N` (Finance), `yes/no` (VPN). Each was mapped per §4.
- **People are named inconsistently.** HR has `MORE, Nikhil` (GCL-0015), `KUMBHAR, Sunil` (GCL-0175) and stray spaces (` Prakash  Bhosale`); 14 directory user accounts have a blank `employee_id`, so I matched them by contractor `work_email` (ext.seema.pujari → CTR-04) or by exact normalised name (nikhil.more → GCL-0015), per §6. Finance names are initials only (`G. Naik`), so Finance was matched by `user_code` as §6 requires, never by name; `r.kulkarni` on VPN has no directory account and was left unmatched rather than guessed from an initial.
- **Old email domain and capitalisation in Booking Console.** 16 logins end in `@ghatpathcoaches.example` (the same mailbox as `@ghatpath.example` per §6), and others are upper-case (`SARIKA.NAIK@GHATPATH.EXAMPLE`). I normalised case and domain before matching to the directory.
- **Blank activity fields and job-title changes.** `varsha.kamble` (directory) has never logged on and was created 2026-07-10, so it is dormant; `meenal.chavan` also has never logged on, but was created 2026-11-20, so it is **not** dormant. Four staff have `previous_job_title` values (e.g. Ajay Chavan, previously IT Support Engineer, now Marketing Executive, still holding `user_admin` and VPN `admin`; Kedar Chougule and Sameer Dessai similarly kept old roles) — I tested roles against the **current** `job_title` per §7, which is what produced those EXCESS_ROLE findings.

## 6. Method

I built one current record per person (latest `join_date` for duplicate IDs; 210 employees + 14 contractors), classified leavers (25) and expired contractors (3; `access_end` 2026-11-30 itself is **not** expired, so CTR-07 was not flagged) on the 30 November 2026 review date, then matched every account in the §6 order and saved the result in `identity_map.csv` (261 accounts):

| matched_by | directory | booking_console | finance | vpn |
| --- | --- | --- | --- | --- |
| employee_id / user_code / vpn_username / directory_email | 99 | 90 | 13 | 29 |
| contractor_email | 1 | 0 | 0 | 0 |
| name | 11 | 0 | 0 | 0 |
| non_person | 4 | 6 | 2 | 0 |
| unmatched | 2 | 2 | 1 | 1 |

Rules AR-1 to AR-8 and SOD-1 to SOD-4 were applied with the §7 precedence rules (no EXCESS_ROLE/DORMANT or SoD on top of LEAVER_ENABLED/CONTRACTOR_EXPIRED; POST_EXIT_ACTIVITY always added), converting every timestamp to IST before comparison. The work is a single standard-library Python script, `review.py`: run `python3 review.py`, then `python3 tools/check_findings.py findings.csv` (output in `README.md`). Re-running it reproduces `findings.csv` and `identity_map.csv` exactly from the kit files.

## 7. Limits

This review works only from the four exports and HR/contractor files at 09:00 IST on 30 November 2026. Except for VPN, the exports give only a *last* activity timestamp per account — there are no transaction, refund/payment, IP-address or device logs for directory, Booking Console or Finance — so I can show that a post-exit logon occurred but not what was done in that session, nor who physically used the credentials (the exports cannot distinguish the former employee from anyone else holding the password). Accounts that were created and deleted between exports, roles beyond those listed in the role columns, and whether dormant accounts are still needed operationally would need manager confirmation and fuller logs next time. I would ask next quarter for: per-login audit logs (with source IP) for all four systems, a leaver/contractor-end feed with timestamps, and confirmation of an owner for every non-person account.

Of the 48 findings, 3 are Critical and 22 High, and the first action for the security lead today is the post-exit escalation in `ESCALATION.md`.
