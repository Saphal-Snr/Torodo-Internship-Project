# Remediation plan — December 2026 cycle

Ghatpath Coach Lines Pvt Ltd (fictional) · Plan date 1 December 2026 · Prepared by: Saphal-Snr

## 1. What changed since last quarter

The tool read 315 unique components across the six applications and 189 advisory groups (13 withdrawn groups were skipped). It produced 105 findings: 103 actionable findings and 2 findings closed by valid VEX “not affected” statements. By ticket action there are 88 NEW findings, 10 EXISTING findings carried forward from open tickets, 1 REOPEN (a previously fixed kiosk finding is back), 3 EXCEPTION_ACTIVE findings, 1 EXCEPTION_EXPIRED finding, and 2 NOT_AFFECTED findings. Four old tickets no longer need work and are listed in section 5. Priorities for the 103 actionable findings are P1: 7, P2: 30, P3: 49 and P4: 17; 7 actionable findings are already overdue because their clocks started when last quarter’s tickets were opened.

## 2. Do this week (P1)

| App | Component | Upgrade | Advisory | Why P1 | Owner | Due |
| --- | --- | --- | --- | --- | --- | --- |
| payments-adapter | nargzip | 2.4.2 -> 2.5.0 | OPA-2026-0574 | actively exploited, partner-facing; ticket already overdue | Payments team | 2026-08-28 |
| booking-web | kav-parse | 2.4.0-rc.2 -> 2.4.0 | OPA-2026-0102 | actively exploited and critical, internet-facing; ticket already overdue | Web team | 2026-11-09 |
| booking-web | bha-crypt | 0.3.6 -> 1.0.0 | OPA-2026-0546 | actively exploited, internet-facing booking website | Web team | 2026-12-08 |
| booking-web | pex-auth | 4.1.0 -> 4.1.2 | OPA-2026-0116 | actively exploited, internet-facing; partner VEX statement invalid | Web team | 2026-12-08 |
| kiosk-firmware | libpolsql | 1.2.13-2+deb12u1 -> 1.2.13-2+deb12u2 | OPA-2026-0303 | actively exploited and critical | Depot systems team | 2026-12-08 |
| payments-adapter | fen-pay | 2.3.0 -> 2.3.5 | OPA-2026-0208 | actively exploited, partner-facing payments adapter | Payments team | 2026-12-08 |
| payments-adapter | rav-mime | 1.7.3 -> none | OPA-2026-0623 | actively exploited, partner-facing; no safe target in registry | Payments team | 2026-12-08 |

## 3. Per owner team

Grouped by upgrade: one row is one component upgrade in one application, even when it closes several findings. “Due” is the earliest due date among the findings that upgrade closes (or the exception end date where the only finding is under an active exception).

### Web team

| App | Component | Upgrade | Findings closed | Highest priority | Due | Major upgrade |
| --- | --- | --- | --- | --- | --- | --- |
| booking-web | bha-crypt | 0.3.6 -> 1.0.0 | 1 (OPA-2026-0546) | P1 | 2026-12-08 | yes |
| booking-web | bha-hub | 6.1.0 -> 6.1.2 | 1 (OPA-2026-0414) | P2 | 2026-12-31 | no |
| booking-web | bha-pdf | 4.0.1 -> 4.1.0 | 2 (OPA-2026-0533, SEC-2026-116) | P2 | 2026-12-31 | no |
| booking-web | bha-time | 0.6.3 -> 0.7.0 | 2 (OPA-2026-0433, OPA-2026-0458) | P2 | 2026-12-31 | no |
| booking-web | cor-md | 3.1.0 -> 3.2.0 | 1 (OPA-2026-0472) | P2 | 2026-12-31 | no |
| booking-web | cor-tmpl | 2.0.1 -> 2.0.2 | 1 (OPA-2026-0500) | P3 | 2027-03-01 | no |
| booking-web | dap-json | 3.5.3 -> none | 0 (OPA-2026-0486) | P3 | 2027-03-01 | — |
| booking-web | fen-xml | 0.9.1 -> 0.9.3 | 1 (OPA-2026-0110) | P2 | 2026-12-31 | no |
| booking-web | gol-queue | 2.4.0 -> 2.4.1 | 1 (OPA-2026-0498) | P2 | 2026-09-01 | no |
| booking-web | ira-crypt | 3.2.6 -> 4.0.0 | 1 (OPA-2026-0404) | P2 | 2026-12-31 | yes |
| booking-web | jum-cors | 1.2.1 -> 1.2.3 | 1 (OPA-2026-0519) | P3 | 2027-03-01 | no |
| booking-web | kav-parse | 2.4.0-rc.2 -> 2.4.0 | 1 (OPA-2026-0102) | P1 | 2026-11-09 | no |
| booking-web | kel-log | 3.3.0 -> 3.3.2 | 1 (OPA-2026-0113) | P3 | 2027-03-01 | no |
| booking-web | lum-sanitize | 1.4.2 -> 1.5.0 | 1 (OPA-2026-0109) | P3 | 2027-03-01 | no |
| booking-web | mel-fmt | v1.9.4 -> 1.10.0 | 1 (OPA-2026-0103) | P3 | 2027-03-01 | no |
| booking-web | mun-form | 4.1.0 -> 4.1.1 | 1 (OPA-2026-0460) | P2 | 2026-12-31 | no |
| booking-web | nar-auth | 0.6.0 -> 1.2.2 | 1 (OPA-2026-0418) | P2 | 2026-09-24 | yes |
| booking-web | osh-cors | 2.0.7 -> none | 0 (OPA-2026-0530) | P2 | 2026-12-31 | — |
| booking-web | pex-auth | 4.1.0 -> 4.1.2 | 1 (OPA-2026-0116) | P1 | 2026-12-08 | no |
| booking-web | pol-upload | 2.2.0 -> 2.5.0 | 1 (OPA-2026-0107) | P2 | exception until 2027-01-31 | no |
| booking-web | sab-socket | 6.2.0 -> 6.2.3 | 1 (OPA-2026-0118) | P3 | 2027-03-01 | no |
| booking-web | tal-fmt | 3.1.0 -> none | 0 (OPA-2026-0455) | P2 | 2026-12-31 | — |
| booking-web | tup-jwt | 1.8.2 -> 1.8.3 | 1 (OPA-2026-0105) | P2 | 2026-12-31 | no |
| booking-web | tup-jwt | 2.2.0 -> 2.2.1 | 1 (OPA-2026-0105) | P2 | 2026-12-31 | no |
| booking-web | yam-form | 2.0.0 -> 2.1.1 | 1 (OPA-2026-0448) | P2 | 2026-12-31 | no |

### Platform team

| App | Component | Upgrade | Findings closed | Highest priority | Due | Major upgrade |
| --- | --- | --- | --- | --- | --- | --- |
| booking-api | bha-http | 3.3.2 -> 3.4 | 1 (OPA-2026-0600) | P2 | 2026-12-31 | no |
| booking-api | dap-md | 0.2.1 -> 0.7.0 | 1 (OPA-2026-0619) | P3 | 2027-03-01 | no |
| booking-api | daplog | 0.10 -> 0.12.4 | 2 (OPA-2026-0622, OPA-2026-0641) | P2 | 2026-12-31 | no |
| booking-api | dapparse | 0.2.5 -> 0.2.6 | 1 (OPA-2026-0582) | P2 | 2026-12-31 | no |
| booking-api | dhohttp | 1.5.1 -> 1.5.4 | 1 (OPA-2026-0609) | P2 | 2026-12-31 | no |
| booking-api | dhoretry | 0.12.post1 -> 0.12.1 | 1 (OPA-2026-0578) | P3 | 2027-03-01 | no |
| booking-api | firdiff | 2.3.0 -> 2.4.2 | 1 (SEC-2026-122) | P3 | 2027-03-01 | no |
| booking-api | halparse | 4.6.1 -> none | 0 (OPA-2026-0620, OPA-2026-0635) | P2 | 2026-12-31 | — |
| booking-api | kav-pdf | 3.1rc1 -> 3.1 | 1 (OPA-2026-0203) | P2 | 2026-11-11 | no |
| booking-api | nar-mail | 1.6.1 -> 1.6.2 | 1 (OPA-2026-0598) | P2 | 2026-12-31 | no |
| booking-api | simdiff | 0.13.3 -> 0.14 | 1 (OPA-2026-0571) | P2 | 2026-12-31 | no |
| booking-api | tal-sms | 4.12.4 -> none | 0 (OPA-2026-0565) | P2 | 2026-12-31 | — |
| ops-dashboard | bha-pdf | 4.0.1 -> 4.1.0 | 2 (OPA-2026-0533, SEC-2026-116) | P3 | 2027-03-01 | no |
| ops-dashboard | bha-time | 0.6.4 -> 0.7.0 | 1 (OPA-2026-0458) | P3 | 2027-03-01 | no |
| ops-dashboard | dap-json | 3.5.4 -> none | 0 (OPA-2026-0486) | P4 | 2027-05-30 | — |
| ops-dashboard | dex-template | 4.0.2 -> 4.0.3 | 1 (OPA-2026-0106) | P4 | 2027-05-30 | no |
| ops-dashboard | gar-http | 3.2.0 -> 3.2.4 | 1 (OPA-2026-0111) | P4 | 2027-05-19 | no |
| ops-dashboard | hob-mail | 1.1.0 -> 1.1.2 | 1 (SEC-2026-051) | P4 | 2027-05-30 | no |
| ops-dashboard | jum-gzip | 2.6.1 -> 2.7.2 | 1 (OPA-2026-0408) | P3 | 2027-03-01 | no |
| ops-dashboard | quil-orm | 0.8.0 -> 0.8.2 | 1 (OPA-2026-0117) | P3 | 2027-03-01 | no |
| ops-dashboard | tup-cache | 2.1.0+build.77 -> 2.1.1 | 1 (OPA-2026-0104) | P4 | 2027-05-30 | no |
| ops-dashboard | zor-zip | 1.0.4 -> 1.0.5 | 1 (OPA-2026-0119) | P3 | 2027-03-01 | no |

### Payments team

| App | Component | Upgrade | Findings closed | Highest priority | Due | Major upgrade |
| --- | --- | --- | --- | --- | --- | --- |
| payments-adapter | abo-md | 3.2.5 -> 3.2.6 | 1 (OPA-2026-0573) | P3 | 2027-01-19 | no |
| payments-adapter | abo-mime | 0.12.0 -> 0.13.0 | 1 (OPA-2026-0560) | P4 | 2027-05-30 | no |
| payments-adapter | bha-http | 3.3.2 -> 3.4 | 1 (OPA-2026-0600) | P3 | 2027-03-01 | no |
| payments-adapter | dap-md | 0.6.0 -> 0.7.0 | 1 (OPA-2026-0594) | P3 | 2026-11-18 | no |
| payments-adapter | daplog | 0.12.3 -> 0.12.4 | 1 (OPA-2026-0622) | P3 | exception until 2027-02-28 | no |
| payments-adapter | dapparse | 0.2.4 -> 0.2.6 | 2 (OPA-2026-0582, OPA-2026-0593) | P2 | 2026-12-31 | no |
| payments-adapter | fen-pay | 2.3.0 -> 2.3.5 | 1 (OPA-2026-0208) | P1 | 2026-12-08 | no |
| payments-adapter | halparse | 4.9.1 -> none | 0 (OPA-2026-0620) | P3 | 2027-03-01 | — |
| payments-adapter | mel-xml | 0.12.0 -> 0.12.3 | 1 (OPA-2026-0204) | P2 | 2026-12-31 | no |
| payments-adapter | nargzip | 2.4.2 -> 2.5.0 | 1 (OPA-2026-0574) | P1 | 2026-08-28 | no |
| payments-adapter | rav-mime | 1.7.3 -> none | 0 (OPA-2026-0623) | P1 | 2026-12-08 | — |
| payments-adapter | rin-socket-utils | 1.4.post1 -> 1.4.post2 | 1 (OPA-2026-0201) | P2 | 2026-12-31 | no |
| payments-adapter | tal-retry | 2.9 -> 2.10.1 | 1 (OPA-2026-0572) | P2 | 2026-11-02 | no |

### Depot systems team

| App | Component | Upgrade | Findings closed | Highest priority | Due | Major upgrade |
| --- | --- | --- | --- | --- | --- | --- |
| depot-sync | bha-http | 3.1.1 -> 3.4 | 1 (OPA-2026-0600) | P3 | 2027-03-01 | no |
| depot-sync | cha-mail | 7.23.1-3 -> 7.23.2-1 | 1 (OPA-2026-0735) | P3 | 2027-03-01 | no |
| depot-sync | dap-md | 0.4.0.post1 -> 0.7.0 | 2 (OPA-2026-0594, OPA-2026-0619) | P3 | 2027-03-01 | no |
| depot-sync | eko-queue | 6.17.0-1+deb12u1 -> 6.18.0-1 | 1 (OPA-2026-0770) | P3 | 2027-03-01 | no |
| depot-sync | firdiff | 2.2.1 -> 2.4.2 | 2 (OPA-2026-0649, SEC-2026-122) | P3 | 2027-03-01 | no |
| depot-sync | kor-event | 0.0.7-2 -> 0.0.8-1 | 1 (OPA-2026-0674) | P3 | 2027-03-01 | no |
| depot-sync | libbhamime | 0.28.2-2 -> 0.30.0-1 | 1 (OPA-2026-0786) | P3 | 2027-03-01 | no |
| depot-sync | libchasocket | 5.25.3-1 -> 5.25.4-1 | 1 (OPA-2026-0731) | P4 | 2027-05-30 | no |
| depot-sync | libhali18n | 1.21.2-2 -> 1.21.2-3 | 1 (OPA-2026-0678) | P3 | 2027-03-01 | no |
| depot-sync | libnarsms | 5.17.4-1 -> 5.17.4-2 | 1 (OPA-2026-0761) | P4 | 2027-05-30 | no |
| depot-sync | libsimevent | 8.5.1-1 -> 8.5.1-1+deb12u1 | 1 (OPA-2026-0784) | P3 | 2027-03-01 | no |
| depot-sync | lumssh-client | 1:8.4p1-5 -> 1:8.4p1-6 | 1 (OPA-2026-0304) | P3 | 2027-03-01 | no |
| depot-sync | rav-mime | 1.7.3 -> none | 0 (OPA-2026-0623) | P2 | 2026-12-31 | — |
| depot-sync | tal-sms | 4.13 -> none | 0 (OPA-2026-0565) | P3 | 2027-03-01 | — |
| depot-sync | vash-crypt | 1.9.8 -> 2.0.0 | 1 (OPA-2026-0202) | P3 | 2027-03-01 | yes |
| kiosk-firmware | bel-auth | 8.22.1-4 -> 8.22.3-1 | 1 (OPA-2026-0777) | P3 | 2027-03-01 | no |
| kiosk-firmware | bel-json | 2.8.6-1 -> none | 0 (OPA-2026-0725) | P3 | 2027-03-01 | — |
| kiosk-firmware | dho-sms | 0.7.1-2 -> 0.7.4-1 | 1 (OPA-2026-0773) | P4 | 2027-05-30 | no |
| kiosk-firmware | fenlib-c | 2.31-13+deb11u5 -> 2.31-13+deb11u7 | 1 (OPA-2026-0306) | P3 | 2027-03-01 | no |
| kiosk-firmware | hal-event | 7.17.12-2 -> none | 0 (OPA-2026-0753, OPA-2026-0763) | P3 | 2027-03-01 | — |
| kiosk-firmware | hal-mime | 5.1.8-3 -> 5.2.0-2 | 1 (OPA-2026-0757) | P4 | 2027-05-30 | no |
| kiosk-firmware | ira-tmpl | 4.10.12-2 -> 4.10.13-1 | 1 (OPA-2026-0727) | P4 | 2027-05-30 | no |
| kiosk-firmware | jum-json | 8.2.1-1 -> 8.2.2-1 | 1 (OPA-2026-0662) | P3 | 2027-01-02 | no |
| kiosk-firmware | libbhamime | 0.29.0-1 -> 0.30.0-1 | 1 (OPA-2026-0786) | P3 | 2027-03-01 | no |
| kiosk-firmware | libchasocket | 5.25.0-3+deb12u1 -> 5.25.4-1 | 2 (OPA-2026-0731, OPA-2026-0747) | P3 | 2027-03-01 | no |
| kiosk-firmware | libhali18n | 1.21.2-2 -> 1.21.2-3 | 1 (OPA-2026-0678) | P3 | 2027-03-01 | no |
| kiosk-firmware | libmelz | 2.6.0~rc1-1 -> 2.6.0-1 | 1 (OPA-2026-0302) | P3 | 2027-03-01 | no |
| kiosk-firmware | libnarsms | 5.17.0-1 -> 5.17.4-2 | 1 (OPA-2026-0761) | P4 | 2027-05-30 | no |
| kiosk-firmware | libpolsql | 1.2.13-2+deb12u1 -> 1.2.13-2+deb12u2 | 1 (OPA-2026-0303) | P1 | 2026-12-08 | no |
| kiosk-firmware | libvelretry | 1.23.0-1 -> 1.23.0-2 | 1 (OPA-2026-0700) | P4 | 2027-05-30 | no |
| kiosk-firmware | mun-http | 3.9.2-2 -> 3.9.2-3+deb12u1 | 1 (OPA-2026-0780) | P3 | 2027-03-01 | no |
| kiosk-firmware | pal-uuid | 5.26.0-1 -> 5.27.0-1 | 1 (OPA-2026-0719) | P3 | exception until 2027-01-28 | no |
| kiosk-firmware | zen-gzip | 3.4.1-4+deb12u1 -> 3.4.2-1 | 1 (OPA-2026-0721) | P3 | 2027-03-01 | no |

## 4. Upgrades that need extra care

**Major upgrades (plan and test carefully):** booking-web `bha-crypt` 0.3.6 -> 1.0.0 (P1), booking-web `ira-crypt` 3.2.6 -> 4.0.0 (P2), booking-web `nar-auth` 0.6.0 -> 1.2.2 (P2, already overdue), and depot-sync `vash-crypt` 1.9.8 -> 2.0.0 (P3; its exception expired on 2026-11-15, so the clock restarted at the plan date).

**No safe target (`none`) in the registry — do not force an upgrade to an affected or pre-release version.** Ask the development partner for a fixed release, consider replacing/removing the component, or add a compensating control and a dated exception:

| App | Component | Installed | Highest priority | Due | Advisories still present |
| --- | --- | --- | --- | --- | --- |
| booking-api | halparse | 4.6.1 | P2 | 2026-12-31 | OPA-2026-0620, OPA-2026-0635 |
| booking-api | tal-sms | 4.12.4 | P2 | 2026-12-31 | OPA-2026-0565 |
| booking-web | dap-json | 3.5.3 | P3 | 2027-03-01 | OPA-2026-0486 |
| booking-web | osh-cors | 2.0.7 | P2 | 2026-12-31 | OPA-2026-0530 |
| booking-web | tal-fmt | 3.1.0 | P2 | 2026-12-31 | OPA-2026-0455 |
| depot-sync | rav-mime | 1.7.3 | P2 | 2026-12-31 | OPA-2026-0623 |
| depot-sync | tal-sms | 4.13 | P3 | 2027-03-01 | OPA-2026-0565 |
| kiosk-firmware | bel-json | 2.8.6-1 | P3 | 2027-03-01 | OPA-2026-0725 |
| kiosk-firmware | hal-event | 7.17.12-2 | P3 | 2027-03-01 | OPA-2026-0753, OPA-2026-0763 |
| ops-dashboard | dap-json | 3.5.4 | P4 | 2027-05-30 | OPA-2026-0486 |
| payments-adapter | halparse | 4.9.1 | P3 | 2027-03-01 | OPA-2026-0620 |
| payments-adapter | rav-mime | 1.7.3 | P1 | 2026-12-08 | OPA-2026-0623 |

**Pre-release versions currently in production:** booking-web `kav-parse` 2.4.0-rc.2 (P1, overdue — move to 2.4.0 now), booking-api `kav-pdf` 3.1rc1 (P2, overdue — move to 3.1), and kiosk-firmware `libmelz` 2.6.0~rc1-1 (P3 — move to 2.6.0-1).

## 5. Tickets to close

| Ticket | App | Component | Advisory | Reason in plain words |
| --- | --- | --- | --- | --- |
| VUL-1007 | booking-web | jin-queue | OPA-2026-0112 | The advisory was withdrawn, so the ticket no longer represents a live weakness. |
| VUL-1008 | booking-web | nim-img | OPA-2026-0114 | The partner’s valid “not affected” statement applies, so there is nothing to fix for this ticket. |
| VUL-1009 | booking-api | sab-json | OPA-2026-0209 | The matching weakness is no longer present at the installed version. |
| VUL-1010 | ops-dashboard | pex-chart | OPA-2026-0120 | The matching weakness is no longer present at the installed version. |

## 6. Exceptions and VEX

- **Active exceptions (keep the workaround, diary the end date):** VUL-1005 booking-web `pol-upload` (OPA-2026-0107) until 2027-01-31; VUL-1018 kiosk-firmware `pal-uuid` (OPA-2026-0719) until 2027-01-28; VUL-1019 payments-adapter `daplog` (OPA-2026-0622) until 2027-02-28.
- **Expired exception:** VUL-1006 depot-sync `vash-crypt` (OPA-2026-0202) ended 2026-11-15. It is now EXCEPTION_EXPIRED, priority P3, due 2027-03-01 for the 1.9.8 -> 2.0.0 major upgrade.
- **Valid VEX “not affected”:** booking-web `nim-img` 2.0.4 for OPA-2026-0114 (VUL-1008 to close) and ops-dashboard `orv-form` 1.3.0 for OPA-2026-0115, named in the statement by its SEC alias SEC-2026-060. Both findings are NOT_AFFECTED.
- **Invalid VEX:** booking-web `pex-auth` 4.1.0 for OPA-2026-0116 has no justification, so it is ignored (counted as 1 invalid statement) and the finding stays P1. Ask the partner either to supply a valid justification with evidence or to confirm the fix to 4.1.2 — do not close VUL tickets on this statement.
- **Under investigation:** booking-web `sab-socket` 6.2.0 for OPA-2026-0118 remains actionable at P3 (due 2027-03-01). Ask the partner for a dated conclusion; if it becomes “affected”, the planned 6.2.3 upgrade should proceed.
- **VEX that does not apply:** ops-dashboard `quil-orm` is installed at 0.8.0, but the partner statement names 0.7.5. A statement about a different version does not apply, so the OPA-2026-0117 finding remains actionable (P3, upgrade to 0.8.2).

