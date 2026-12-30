# Escalation — post-exit activity found in quarterly access review

**To:** Security lead, IT team  
**From:** Quarterly user access review (review date: 30 November 2026; exports taken 09:00 IST that morning)  
**Subject:** Possible incident — accounts used after the person's exit date. Please act today.

Post-exit activity was found in **two systems for one former employee, and in one system for another former employee** (3 findings in total, `findings.csv` F-001 to F-003 — all Critical). I am not guessing why this happened; the times and log details below are what the exports show.

---

## 1. Aarti Deshpande (GCL-0181) — directory and VPN

- **Status:** Leaver. HR `exit_date` **2026-11-14** (last working day), so access was allowed only until **2026-11-14 23:59:59 IST**.
- **Directory:** Account `aarti.deshpande` is still `enabled = TRUE`. Its `last_logon_utc` is `2026-11-21T16:41:07Z`, which is **2026-11-21 22:11:07 IST** — a week after her exit date.
- **VPN:** Account `aarti.deshpande` is still `enabled = yes` (group `staff`). The VPN session log shows **two sessions that started after her exit**:
  - `VS100227` — starts `2026-11-14T19:05:33Z` = **2026-11-15 00:35:33 IST**, ends 2026-11-15 03:18:02 IST, client IP **192.0.2.201**, bytes in 2,118,004, **bytes out 389,551,210**.
  - `VS100247` — starts `2026-11-21T16:40:12Z` = **2026-11-21 22:10:12 IST**, ends 2026-11-21 23:32:40 IST, client IP **192.0.2.201**, bytes in 1,004,877, **bytes out 612,904,335**.
- **For comparison, her sessions before she left** (`VS100109` 2026-10-06, `VS100167` 2026-10-23, `VS100207` 2026-11-10, all IST) came from a different client IP, 198.51.100.23, with bytes out of 2,331,902 each time. The two post-exit sessions come from 192.0.2.201 and have far larger bytes-out volumes. I am reporting these facts only — the exports do not show who was at the keyboard.

## 2. Ashwini Ghorpade (GCL-0138) — Booking Console

- **Status:** Leaver. HR `exit_date` **2026-10-31**, so access was allowed only until **2026-10-31 23:59:59 IST**.
- **Booking Console:** Account `ashwini.ghorpade@ghatpath.example` is still `Active`. Its `last_login_ist` is `02/11/2026 10:12`. Booking Console timestamps are IST in day/month/year format, so this is **2026-11-02 10:12 IST** — after her exit date. (Her directory account is already disabled and shows no post-exit logon; the Booking Console export carries no IP address, so no client IP can be reported for this login.)

## 3. Immediate steps required (Access Policy §8, POST_EXIT_ACTIVITY)

1. **Escalate to the security lead today as a possible incident.**
2. **Disable all of these persons' accounts now** — for Aarti Deshpande: directory (`aarti.deshpande`) and VPN (`aarti.deshpande`), plus any other account she holds; for Ashwini Ghorpade: Booking Console (`ashwini.ghorpade@ghatpath.example`), plus any other account she holds.
3. **Keep all logs** — in particular the VPN session records VS100227 and VS100247, the directory logon record, and the Booking Console login record. Please preserve the underlying system logs before they rotate.
4. **Do not contact the former employees** about this activity.

## 4. How I checked (so nothing else was missed)

Every account matched to a leaver (25 current leavers) or an expired contractor (3, on the 30 November 2026 review date) was checked in all four systems: directory `last_logon_utc`, Booking Console `last_login_ist`, Finance `last_login`, and every VPN session start in `vpn_sessions.csv` — converted to IST and compared with 23:59:59 IST on the person's exit/access-end date. Only the three findings above were post-exit. For example, Madhuri Gavade's VPN session starting `2026-09-30T18:10:04Z` is 23:40:04 IST on her exit date (2026-09-30), so it is **not** post-exit, and no finding was raised for it.
