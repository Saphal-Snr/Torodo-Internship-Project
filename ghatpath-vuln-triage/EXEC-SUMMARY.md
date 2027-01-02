# Vulnerability status — one page for the managing director

**Where we stand on 1 December 2026:** We checked 315 parts inside our six main programs and found 103 problems that teams need to fix. Seven are urgent, seven are already late, and four old tickets can be closed because the problem has gone.

**Most urgent:**

- Booking website: update `bha-crypt` to 1.0.0. This flaw is already being attacked. Due 8 December.
- Booking website: move `kav-parse` from a trial version to 2.4.0. Already attacked and already late.
- Booking website: update `pex-auth` to 4.1.2. Already attacked. Due 8 December.
- Payments service: update `fen-pay` to 2.3.5. Already attacked. Due 8 December.
- Payments service: update `nargzip` to 2.5.0. Already attacked and already late.
- Payments service: `rav-mime` is attacked, but no safe fixed version exists yet. Due 8 December.
- Ticket machines: update `libpolsql`. Already attacked and in the most serious category. Due 8 December.

**Overdue:** Seven fixes passed their due dates because last quarter’s work was never finished. The oldest is the payments `nargzip` fix from August. Late urgent fixes matter most because attackers may already know how to use them.

**Decisions needed from you:**

- Approve time for four larger upgrades, which need extra testing.
- Agree a temporary safeguard for 12 parts where no safe fixed version exists.
- Press our supplier for evidence on one claim that a flaw “does not affect us”, and for a finish date on one check still open.
- Confirm whether three temporary exceptions ending in January and February should end or be renewed.

**Next review:** 8 December 2026 for the urgent items, then 31 December for the next batch.
