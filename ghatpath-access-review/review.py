#!/usr/bin/env python3
"""
Ghatpath Coach Lines - Q3 2026-27 Quarterly User Access Review
Review date: 30 November 2026 (exports taken 09:00 IST that day)

Implements policy/ACCESS-POLICY.md v1.3 exactly:
- Section 3: current HR record = latest join_date per employee_id
- Section 4: what "enabled" means per system (Locked booking = enabled)
- Section 6: matching order directory -> booking -> finance -> vpn
- Section 7: AR-1..AR-8 and SOD-1..SOD-4 with precedence rules
- Section 8: required actions; Section 9: findings.csv format

All timestamps are converted to IST (UTC+5:30) before comparison with
HR calendar dates. exit_date / access_end = last allowed day
(access allowed until 23:59:59 IST that day).

Usage:  python3 review.py
Outputs: findings.csv, identity_map.csv (in this folder)
Standard library only.
"""
import csv
import collections
import re
from datetime import datetime, date, time, timezone, timedelta
from pathlib import Path

BASE = Path(__file__).resolve().parent
REVIEW_DATE = date(2026, 11, 30)
IST = timezone(timedelta(hours=5, minutes=30))
UTC = timezone.utc
THRESHOLD_90 = datetime(2026, 9, 1, 0, 0, tzinfo=IST)   # 2026-08-31 18:30 UTC
CREATED_CUTOFF = date(2026, 10, 31)                     # "before 31 October 2026"

ACTIONS = {
    "POST_EXIT_ACTIVITY": "Escalate to the security lead today as a possible incident. Disable all of the person's accounts. Keep all logs. Do not contact the former employee.",
    "LEAVER_ENABLED": "Disable within 1 working day.",
    "CONTRACTOR_EXPIRED": "Disable within 1 working day and tell the sponsor.",
    "EXCESS_ROLE": "Remove the extra roles within 5 working days.",
    "DORMANT": "Ask the manager to confirm the need; disable if there is no reply in 10 working days.",
    "UNMATCHED_ACCOUNT": "Disable within 1 working day unless an owner is found and recorded.",
    "UNREGISTERED_SERVICE": "Register with an owner within 5 working days, or disable.",
    "ORPHANED_OWNER": "Assign a new owner within 5 working days.",
    "SOD_CONFLICT": "Remove one of the two roles, or record a signed exception with a compensating control.",
}
SEVERITY = {
    "LEAVER_ENABLED": ("AR-1", "High"),
    "POST_EXIT_ACTIVITY": ("AR-2", "Critical"),
    "CONTRACTOR_EXPIRED": ("AR-3", "High"),
    "EXCESS_ROLE": ("AR-4", "Medium"),
    "DORMANT": ("AR-5", "Low"),
    "UNMATCHED_ACCOUNT": ("AR-6", "High"),
    "UNREGISTERED_SERVICE": ("AR-7", "Medium"),
    "ORPHANED_OWNER": ("AR-8", "Medium"),
    "SOD_CONFLICT": ("SOD", "High"),  # rule_ref filled per SOD rule
}


def load(rel):
    with open(BASE / rel, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def parse_hr_date(s):
    """HR dates are DD-MM-YYYY or YYYY-MM-DD (both occur in the roster)."""
    if s is None or not str(s).strip():
        return None
    s = str(s).strip()
    for fmt in ("%Y-%m-%d", "%d-%m-%Y"):
        try:
            return datetime.strptime(s, fmt).date()
        except ValueError:
            pass
    raise ValueError(f"Unrecognised HR date: {s!r}")


def parse_utc(s):
    """directory/finance/vpn UTC timestamps."""
    if s is None or not str(s).strip():
        return None
    s = str(s).strip()
    if s.endswith(" UTC"):
        return datetime.strptime(s, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=UTC)
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def parse_booking_time(s):
    """Booking Console: IST, DD/MM/YYYY HH:MM (day first)."""
    if s is None or not str(s).strip():
        return None
    return datetime.strptime(str(s).strip(), "%d/%m/%Y %H:%M").replace(tzinfo=IST)


def fmt_ist(dt):
    return dt.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S IST")


def clean_display_name(name):
    """'LASTNAME, Firstname' -> 'Firstname LASTNAME'; collapse spaces."""
    n = re.sub(r"\s+", " ", name.strip())
    if "," in n:
        last, first = n.split(",", 1)
        n = re.sub(r"\s+", " ", f"{first.strip()} {last.strip()}").strip()
    return n


def norm_name(name):
    return clean_display_name(name).lower()


def norm_email(e):
    """Booking mailbox equivalence: @ghatpathcoaches.example == @ghatpath.example."""
    return e.strip().lower().replace("@ghatpathcoaches.example", "@ghatpath.example")


# ---------------------------------------------------------------- people
hr_raw = load("hr/hr_roster.csv")
current_emp = {}  # employee_id -> (join_date, row), latest join_date wins (Sec 3)
for r in hr_raw:
    jd = parse_hr_date(r["join_date"])
    eid = r["employee_id"]
    if eid not in current_emp or jd > current_emp[eid][0]:
        current_emp[eid] = (jd, r)

contractors = {r["contractor_id"]: r for r in load("hr/contractors.csv")}

people = {}  # person_id -> info dict
for eid, (jd, r) in current_emp.items():
    exit_d = parse_hr_date(r["exit_date"])
    people[eid] = {
        "person_id": eid, "kind": "employee", "name_raw": r["full_name"],
        "job": r["job_title"], "join": jd, "end": exit_d,
        "is_leaver": (r["status"] == "Left" and exit_d is not None and exit_d <= REVIEW_DATE),
        "is_expired": False, "sponsor": None,
    }
for cid, r in contractors.items():
    end_d = parse_hr_date(r["access_end"])
    people[cid] = {
        "person_id": cid, "kind": "contractor", "name_raw": r["full_name"],
        "job": r["contractor_role"], "join": parse_hr_date(r["access_start"]),
        "end": end_d,
        "is_leaver": False,
        "is_expired": (end_d is not None and end_d < REVIEW_DATE),  # Sec 3: strictly before review date
        "sponsor": r["sponsor_employee_id"],
    }
for p in people.values():
    p["name"] = clean_display_name(p["name_raw"])
    p["is_current"] = (not p["is_leaver"]) and (not p["is_expired"])
    p["end_threshold"] = (
        datetime.combine(p["end"], time(23, 59, 59), tzinfo=IST) if p["end"] else None
    )

matrix = {r["job_title"]: r for r in load("policy/role_matrix.csv")}
sod_rules = load("policy/sod_rules.csv")
register = load("policy/service_accounts_register.csv")
register_set = {(r["account"].strip().lower(), r["system"]) for r in register}

name_to_pids = collections.defaultdict(list)
for pid, p in people.items():
    name_to_pids[norm_name(p["name_raw"])].append(pid)


def allowed_roles(job, system):
    row = matrix[job]
    val = row[system].strip()
    if val == "none":
        return set()
    if system == "booking_console":
        return {x.strip() for x in val.split(";") if x.strip()}
    if system == "finance":
        return {x.strip() for x in val.split("|") if x.strip()}
    return {val}  # vpn: single group staff/admin/vendor


# ---------------------------------------------------------------- matching (Sec 6)
directory_rows = load("exports/directory_accounts.csv")
booking_rows = load("exports/booking_console_users.csv")
finance_rows = load("exports/finance_users.csv")
vpn_rows = load("exports/vpn_accounts.csv")
vpn_session_rows = load("exports/vpn_sessions.csv")


def directory_match(r):
    """Returns (person_id or None, matched_by, is_person_account)."""
    if r["account_type"] != "user":
        return None, "non_person", False
    eid = r["employee_id"].strip()
    if eid:
        if eid in people:
            return eid, "employee_id", True
        return None, "unmatched", True
    # blank employee_id: contractor work_email first ...
    for cid, c in contractors.items():
        if r["email"].strip().lower() == c["work_email"].strip().lower():
            return cid, "contractor_email", True
    # ... otherwise exact normalised display_name, exactly one person
    hits = name_to_pids.get(norm_name(r["display_name"]), [])
    if len(hits) == 1:
        return hits[0], "name", True
    return None, "unmatched", True


dir_by_username = {}   # username -> record dict
dir_by_email_norm = {}  # normalised email -> record dict
for r in directory_rows:
    pid, how, is_person = directory_match(r)
    rec = {"row": r, "account": r["username"], "person_id": pid,
           "matched_by": how, "is_person": is_person,
           "enabled": r["enabled"] == "TRUE"}
    dir_by_username[r["username"]] = rec
    dir_by_email_norm[norm_email(r["email"])] = rec

accounts = {"directory": [], "booking_console": [], "finance": [], "vpn": []}

for r in directory_rows:
    rec = dir_by_username[r["username"]]
    accounts["directory"].append({**rec, "system": "directory"})

ctr_by_work_email = {c["work_email"].strip().lower(): cid for cid, c in contractors.items()}
for r in booking_rows:
    acct = r["login_email"]
    enabled = r["status"] in ("Active", "Locked")  # Locked counts as enabled (Sec 4)
    if r["user_type"] != "staff":
        rec = {"system": "booking_console", "row": r, "account": acct,
               "person_id": None, "matched_by": "non_person",
               "is_person": False, "enabled": enabled}
    else:
        dent = dir_by_email_norm.get(norm_email(acct))
        cid = ctr_by_work_email.get(acct.strip().lower())
        if dent and dent["person_id"]:
            rec = {"system": "booking_console", "row": r, "account": acct,
                   "person_id": dent["person_id"], "matched_by": "directory_email",
                   "is_person": True, "enabled": enabled}
        elif cid:
            rec = {"system": "booking_console", "row": r, "account": acct,
                   "person_id": cid, "matched_by": "contractor_email",
                   "is_person": True, "enabled": enabled}
        else:
            rec = {"system": "booking_console", "row": r, "account": acct,
                   "person_id": None, "matched_by": "unmatched",
                   "is_person": True, "enabled": enabled}
    accounts["booking_console"].append(rec)

for r in finance_rows:
    acct = r["user_code"]
    enabled = r["active"] == "Y"
    if r["type"] != "named":
        rec = {"system": "finance", "row": r, "account": acct,
               "person_id": None, "matched_by": "non_person",
               "is_person": False, "enabled": enabled}
    else:
        pid = None
        if re.fullmatch(r"GCL\d{4}", acct):
            cand = f"GCL-{acct[3:]}"
            if cand in people:
                pid = cand
        rec = {"system": "finance", "row": r, "account": acct,
               "person_id": pid, "matched_by": ("user_code" if pid else "unmatched"),
               "is_person": True, "enabled": enabled}
    accounts["finance"].append(rec)

for r in vpn_rows:
    acct = r["username"]
    enabled = r["enabled"] == "yes"
    dent = dir_by_username.get(acct)
    if dent and dent["person_id"]:
        rec = {"system": "vpn", "row": r, "account": acct,
               "person_id": dent["person_id"], "matched_by": "vpn_username",
               "is_person": True, "enabled": enabled}
    else:
        rec = {"system": "vpn", "row": r, "account": acct,
               "person_id": None, "matched_by": "unmatched",
               "is_person": True, "enabled": enabled}
    accounts["vpn"].append(rec)

# sessions per VPN username, sorted
sessions_by_user = collections.defaultdict(list)
for s in vpn_session_rows:
    sessions_by_user[s["username"]].append(s)
for lst in sessions_by_user.values():
    lst.sort(key=lambda s: s["start_utc"])


def enabled_label(system, row):
    if system == "directory":
        return f"enabled={row['enabled']}"
    if system == "booking_console":
        return f"status={row['status']}"
    if system == "finance":
        return f"active={row['active']}"
    return f"enabled={row['enabled']}"


def last_activity(rec):
    """Returns (datetime in IST or None, raw string) for AR-2 / AR-5."""
    system, row = rec["system"], rec["row"]
    if system == "directory":
        raw = row["last_logon_utc"]
        dt = parse_utc(raw)
        return (dt.astimezone(IST) if dt else None), raw
    if system == "booking_console":
        raw = row["last_login_ist"]
        return parse_booking_time(raw), raw
    if system == "finance":
        raw = row["last_login"]
        dt = parse_utc(raw)
        return (dt.astimezone(IST) if dt else None), raw
    # vpn handled separately via sessions
    return None, ""


# ---------------------------------------------------------------- findings
findings = []


def add(finding_type, rule_ref, system, account, person_id, evidence):
    sev_rule, sev = SEVERITY[finding_type]
    findings.append({
        "finding_type": finding_type,
        "rule_ref": rule_ref if finding_type == "SOD_CONFLICT" else sev_rule,
        "system": system, "account": account,
        "person_id": person_id or "", "evidence": evidence,
        "severity": sev, "action": ACTIONS[finding_type],
    })


# AR-1 / AR-3 first (needed for precedence)
ar13_account_keys = set()      # (system, account.lower())
persons_with_ar13 = set()
for system in ("directory", "booking_console", "finance", "vpn"):
    for rec in accounts[system]:
        if not rec["enabled"] or not rec["person_id"]:
            continue
        p = people[rec["person_id"]]
        if p["is_leaver"]:
            findings.append({
                "finding_type": "LEAVER_ENABLED", "rule_ref": "AR-1",
                "system": system, "account": rec["account"],
                "person_id": rec["person_id"],
                "evidence": (
                    f"{p['name']} ({rec['person_id']}) is a leaver on the current HR record "
                    f"(status Left, exit_date {p['end'].isoformat()}, last working day; access allowed "
                    f"until 23:59:59 IST that day), but the {system} account is still enabled "
                    f"({enabled_label(system, rec['row'])})."),
                "severity": "High", "action": ACTIONS["LEAVER_ENABLED"]})
            ar13_account_keys.add((system, rec["account"].lower()))
            persons_with_ar13.add(rec["person_id"])
        elif p["is_expired"]:
            findings.append({
                "finding_type": "CONTRACTOR_EXPIRED", "rule_ref": "AR-3",
                "system": system, "account": rec["account"],
                "person_id": rec["person_id"],
                "evidence": (
                    f"{p['name']} ({rec['person_id']}) is an expired contractor: access_end "
                    f"{p['end'].isoformat()} is before the review date 2026-11-30 (sponsor {p['sponsor']}), "
                    f"but the {system} account is still enabled ({enabled_label(system, rec['row'])})."),
                "severity": "High", "action": ACTIONS["CONTRACTOR_EXPIRED"]})
            ar13_account_keys.add((system, rec["account"].lower()))
            persons_with_ar13.add(rec["person_id"])

# AR-2 post-exit activity (always in addition to AR-1/AR-3; even if disabled now)
for system in ("directory", "booking_console", "finance", "vpn"):
    for rec in accounts[system]:
        pid = rec["person_id"]
        if not pid:
            continue
        p = people[pid]
        if not (p["is_leaver"] or p["is_expired"]):
            continue
        thr = p["end_threshold"]
        kind_word = "exit_date" if p["is_leaver"] else "access_end"
        if system == "vpn":
            posts = []
            for s in sessions_by_user.get(rec["account"], []):
                st = parse_utc(s["start_utc"]).astimezone(IST)
                if st > thr:
                    posts.append((s, st))
            if posts:
                first_s, first_st = posts[0]
                last_s, last_st = posts[-1]
                add("POST_EXIT_ACTIVITY", "AR-2", system, rec["account"], pid,
                    f"{len(posts)} VPN session(s) started after {p['name']} ({pid}) "
                    f"{kind_word} {p['end'].isoformat()} 23:59:59 IST: first {first_s['session_id']} "
                    f"start_utc {first_s['start_utc']} = {fmt_ist(first_st)} from {first_s['client_ip']} "
                    f"(bytes_out {first_s['bytes_out']}); latest {last_s['session_id']} start_utc "
                    f"{last_s['start_utc']} = {fmt_ist(last_st)} from {last_s['client_ip']} "
                    f"(bytes_out {last_s['bytes_out']}). VPN account is enabled={rec['row']['enabled']}.")
        else:
            dt_ist, raw = last_activity(rec)
            if dt_ist is not None and dt_ist > thr:
                if system == "directory":
                    ev = (f"Directory last_logon_utc {raw} = {fmt_ist(dt_ist)}, after {p['name']} ({pid}) "
                          f"{kind_word} {p['end'].isoformat()} 23:59:59 IST.")
                elif system == "booking_console":
                    ev = (f"Booking Console last_login_ist {raw} IST (day/month/year = {fmt_ist(dt_ist)}), "
                          f"after {p['name']} ({pid}) {kind_word} {p['end'].isoformat()} 23:59:59 IST.")
                else:
                    ev = (f"Finance last_login {raw} = {fmt_ist(dt_ist)}, after {p['name']} ({pid}) "
                          f"{kind_word} {p['end'].isoformat()} 23:59:59 IST.")
                add("POST_EXIT_ACTIVITY", "AR-2", system, rec["account"], pid, ev)

# AR-6 unmatched enabled person accounts
for system in ("directory", "booking_console", "finance", "vpn"):
    for rec in accounts[system]:
        if not (rec["is_person"] and rec["enabled"] and not rec["person_id"]):
            continue
        r = rec["row"]
        if system == "directory":
            ev = (f"Enabled directory user account {rec['account']} has a blank employee_id; its email "
                  f"matches no contractor work_email and its display_name '{r['display_name']}' matches "
                  f"no employee or contractor exactly, so it cannot be matched under section 6.")
        elif system == "booking_console":
            ev = (f"Enabled Booking Console staff login {rec['account']} has no directory account with "
                  f"that email (old @ghatpathcoaches.example domain treated as the same mailbox) and matches "
                  f"no contractor work_email, so it cannot be matched under section 6.")
        elif system == "finance":
            ev = (f"Enabled Finance named user {rec['account']} converts to employee_id GCL-0999, which is "
                  f"not in hr_roster.csv or contractors.csv (name shown: {r['name']}).")
        else:
            ev = (f"Enabled VPN account {rec['account']} has no directory account with that username, so "
                  f"no person can be identified under section 6 (initial-only guesses are not allowed).")
        add("UNMATCHED_ACCOUNT", "AR-6", system, rec["account"], "", ev)

# AR-7 unregistered non-person accounts (enabled); shared finance login always
for system in ("directory", "booking_console", "finance"):
    for rec in accounts[system]:
        if rec["is_person"] or not rec["enabled"]:
            continue
        registered = (rec["account"].strip().lower(), system) in register_set
        is_finance_shared = (system == "finance" and rec["row"]["type"] == "shared")
        if registered and not is_finance_shared:
            continue
        if is_finance_shared and not registered:
            ev = (f"Enabled Finance shared login {rec['account']} (type shared) is not in "
                  f"service_accounts_register.csv for finance, and shared logins are never allowed "
                  f"in finance even if registered.")
            act = ("Register with an owner within 5 working days, or disable. "
                   "In finance, replace the shared login with named accounts.")
            findings.append({"finding_type": "UNREGISTERED_SERVICE", "rule_ref": "AR-7",
                             "system": system, "account": rec["account"], "person_id": "",
                             "evidence": ev, "severity": "Medium", "action": act})
        elif is_finance_shared:
            ev = (f"Enabled Finance shared login {rec['account']} is in the register, but shared logins "
                  f"are never allowed in finance even if registered.")
            act = ("Register with an owner within 5 working days, or disable. "
                   "In finance, replace the shared login with named accounts.")
            findings.append({"finding_type": "UNREGISTERED_SERVICE", "rule_ref": "AR-7",
                             "system": system, "account": rec["account"], "person_id": "",
                             "evidence": ev, "severity": "Medium", "action": act})
        else:
            ev = (f"Enabled {system} non-person account {rec['account']} is not listed in "
                  f"service_accounts_register.csv for {system}.")
            add("UNREGISTERED_SERVICE", "AR-7", system, rec["account"], "", ev)

# AR-8 orphaned owner of a registered non-person account present (enabled) in an export
export_lookup = {}
for system in ("directory", "booking_console", "finance", "vpn"):
    for rec in accounts[system]:
        export_lookup[(system, rec["account"].strip().lower())] = rec
for reg in register:
    key = (reg["system"], reg["account"].strip().lower())
    rec = export_lookup.get(key)
    if rec is None or not rec["enabled"]:
        continue
    owner = reg["owner_employee_id"]
    op = people.get(owner)
    if op is None:
        add("ORPHANED_OWNER", "AR-8", reg["system"], rec["account"], owner,
            f"Registered {reg['system']} service account {rec['account']} has owner {owner}, who does "
            f"not exist in the current HR records.")
    elif op["is_leaver"]:
        add("ORPHANED_OWNER", "AR-8", reg["system"], rec["account"], owner,
            f"Registered {reg['system']} service account {rec['account']} is owned by {op['name']} "
            f"({owner}), a leaver (exit_date {op['end'].isoformat()}); the account is still enabled "
            f"({enabled_label(reg['system'], rec['row'])}).")

# AR-4 excess roles (booking/finance/vpn person accounts; skip AR-1/AR-3 accounts)
for rec in accounts["booking_console"]:
    if not rec["is_person"] or not rec["enabled"] or not rec["person_id"]:
        continue
    if ("booking_console", rec["account"].lower()) in ar13_account_keys:
        continue
    p = people[rec["person_id"]]
    allow = allowed_roles(p["job"], "booking_console")
    roles = [x.strip() for x in rec["row"]["roles"].split(";") if x.strip()]
    extra = [r for r in roles if r not in allow]
    if extra:
        allow_txt = "none" if not allow else ";".join(sorted(allow))
        add("EXCESS_ROLE", "AR-4", "booking_console", rec["account"], rec["person_id"],
            f"{p['name']} ({rec['person_id']}) is a {p['job']}; the role matrix allows Booking Console "
            f"roles [{allow_txt}], but account {rec['account']} also holds {';'.join(extra)} "
            f"(all roles: {rec['row']['roles']}).")

for rec in accounts["finance"]:
    if not rec["is_person"] or not rec["enabled"] or not rec["person_id"]:
        continue
    if ("finance", rec["account"].lower()) in ar13_account_keys:
        continue
    p = people[rec["person_id"]]
    allow = allowed_roles(p["job"], "finance")
    roles = [x.strip() for x in rec["row"]["roles"].split("|") if x.strip()]
    extra = [r for r in roles if r not in allow]
    if extra:
        if not allow:
            ev = (f"{p['name']} ({rec['person_id']}) is a {p['job']}; the role matrix says none for "
                  f"Finance, so the whole account {rec['account']} is excess (roles: {rec['row']['roles']}).")
        else:
            ev = (f"{p['name']} ({rec['person_id']}) is a {p['job']}; the role matrix allows Finance roles "
                  f"[{'|'.join(sorted(allow))}], but account {rec['account']} also holds {'|'.join(extra)} "
                  f"(all roles: {rec['row']['roles']}).")
        add("EXCESS_ROLE", "AR-4", "finance", rec["account"], rec["person_id"], ev)

for rec in accounts["vpn"]:
    if not rec["is_person"] or not rec["enabled"] or not rec["person_id"]:
        continue
    if ("vpn", rec["account"].lower()) in ar13_account_keys:
        continue
    p = people[rec["person_id"]]
    allow = allowed_roles(p["job"], "vpn")
    grp = rec["row"]["group"]
    if grp not in allow:
        allow_txt = "none" if not allow else "/".join(sorted(allow))
        add("EXCESS_ROLE", "AR-4", "vpn", rec["account"], rec["person_id"],
            f"{p['name']} ({rec['person_id']}) is a {p['job']}; the role matrix allows VPN group "
            f"[{allow_txt}], but VPN account {rec['account']} is in group {grp}.")

# AR-5 dormant (enabled person accounts of current people; skip AR-1/AR-3 accounts)
for system in ("directory", "booking_console", "finance", "vpn"):
    for rec in accounts[system]:
        if not rec["is_person"] or not rec["enabled"] or not rec["person_id"]:
            continue
        if (system, rec["account"].lower()) in ar13_account_keys:
            continue
        p = people[rec["person_id"]]
        if not p["is_current"]:
            continue
        ev = None
        if system == "vpn":
            lst = sessions_by_user.get(rec["account"], [])
            created = parse_hr_date(rec["row"]["created_on"])
            if not lst:
                if created and created < CREATED_CUTOFF:
                    ev = (f"VPN account {rec['account']} ({p['name']}, {rec['person_id']}) has no session in "
                          f"vpn_sessions.csv, which covers 2026-09-01 00:00 IST to the export, so it has had "
                          f"no activity in the last 90 days (created_on {rec['row']['created_on']}).")
            else:
                latest = max(parse_utc(s["start_utc"]).astimezone(IST) for s in lst)
                if latest < THRESHOLD_90:
                    ev = (f"Latest VPN session for {rec['account']} started {fmt_ist(latest)}, before "
                          f"2026-09-01 00:00 IST.")
        else:
            dt_ist, raw = last_activity(rec)
            if dt_ist is None:
                # never used: dormant only if created >30 days before review (before 2026-10-31)
                if system == "directory":
                    created_dt = parse_utc(rec["row"]["created_utc"])
                    created_date = created_dt.astimezone(IST).date()
                    if created_date < CREATED_CUTOFF:
                        ev = (f"Directory account {rec['account']} ({p['name']}, {rec['person_id']}) has never "
                              f"been used (last_logon_utc is blank) and was created {fmt_ist(created_dt)}, "
                              f"before 2026-10-31.")
                else:  # booking / finance: no created date, use HR join / access_start
                    if p["join"] and p["join"] < CREATED_CUTOFF:
                        ev = (f"{system} account {rec['account']} ({p['name']}, {rec['person_id']}) has never "
                              f"been used (last login is blank) and the person's join/access_start "
                              f"{p['join'].isoformat()} is before 2026-10-31.")
            elif dt_ist < THRESHOLD_90:
                field = {"directory": f"last_logon_utc {raw} = {fmt_ist(dt_ist)}",
                         "booking_console": f"last_login_ist {raw} IST",
                         "finance": f"last_login {raw} = {fmt_ist(dt_ist)}"}[system]
                ev = (f"{system} account {rec['account']} ({p['name']}, {rec['person_id']}) has no activity "
                      f"since 2026-09-01 00:00 IST: {field}, before that threshold.")
        if ev:
            add("DORMANT", "AR-5", system, rec["account"], rec["person_id"], ev)

# SOD-1..SOD-4 (enabled person accounts; skip persons with AR-1/AR-3; AR-4 may co-exist)
person_holdings = collections.defaultdict(list)  # pid -> (system, account, role-set)
for rec in accounts["booking_console"]:
    if rec["is_person"] and rec["enabled"] and rec["person_id"]:
        roles = {x.strip() for x in rec["row"]["roles"].split(";") if x.strip()}
        person_holdings[rec["person_id"]].append(("booking_console", rec["account"], roles))
for rec in accounts["finance"]:
    if rec["is_person"] and rec["enabled"] and rec["person_id"]:
        roles = {x.strip() for x in rec["row"]["roles"].split("|") if x.strip()}
        person_holdings[rec["person_id"]].append(("finance", rec["account"], roles))

for rule in sod_rules:
    rid = rule["rule_id"]
    for pid, holdings in person_holdings.items():
        if pid in persons_with_ar13:
            continue
        a_hits = [(s, a) for s, a, roles in holdings if s == rule["system_a"] and rule["role_a"] in roles]
        b_hits = [(s, a) for s, a, roles in holdings if s == rule["system_b"] and rule["role_b"] in roles]
        if not a_hits or not b_hits:
            continue
        p = people[pid]
        if rid == "SOD-4":
            system_out = "booking_console+finance"
            account_out = f"{a_hits[0][1]}; {b_hits[0][1]}"
        else:
            system_out = rule["system_a"]
            # both roles are on the same account in this data; use that account
            common = [a for _, a in a_hits if a in [x[1] for x in b_hits]]
            account_out = common[0] if common else a_hits[0][1]
        ev = (f"{p['name']} ({pid}, {p['job']}) holds both {rule['role_a']} ({rule['system_a']}, "
              f"{a_hits[0][1]}) and {rule['role_b']} ({rule['system_b']}, {b_hits[0][1]}): "
              f"{rule['why']}")
        # note where the matrix itself allows both sides
        findings.append({"finding_type": "SOD_CONFLICT", "rule_ref": rid,
                         "system": system_out, "account": account_out,
                         "person_id": pid, "evidence": ev,
                         "severity": "High", "action": ACTIONS["SOD_CONFLICT"]})

# ---------------------------------------------------------------- order + write
rule_order = {"AR-2": 0, "AR-1": 1, "AR-3": 2, "AR-6": 3, "SOD-1": 4, "SOD-2": 4,
              "SOD-3": 4, "SOD-4": 4, "AR-7": 5, "AR-8": 6, "AR-4": 7, "AR-5": 8}
sys_order = {"directory": 0, "booking_console": 1, "finance": 2, "vpn": 3,
             "booking_console+finance": 4}
findings.sort(key=lambda f: (rule_order[f["rule_ref"]], sys_order[f["system"]],
                             f["account"].lower()))
for i, f in enumerate(findings, 1):
    f["finding_id"] = f"F-{i:03d}"

HEADER = ["finding_id", "finding_type", "rule_ref", "system", "account",
          "person_id", "evidence", "severity", "action"]
with open(BASE / "findings.csv", "w", encoding="utf-8", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=HEADER)
    w.writeheader()
    for f in findings:
        w.writerow({k: f[k] for k in HEADER})

with open(BASE / "identity_map.csv", "w", encoding="utf-8", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["system", "account", "person_id", "matched_by"])
    for system in ("directory", "booking_console", "finance", "vpn"):
        for rec in accounts[system]:
            w.writerow([system, rec["account"], rec["person_id"] or "", rec["matched_by"]])

# ---------------------------------------------------------------- summary
print(f"Current people: {len(people)} "
      f"({sum(1 for p in people.values() if p['is_leaver'])} leavers, "
      f"{sum(1 for p in people.values() if p['is_expired'])} expired contractors)")
print(f"Accounts: " + ", ".join(f"{s}={len(accounts[s])}" for s in accounts) +
      f" (total {sum(len(v) for v in accounts.values())})")
print("Matched-by counts:")
mb = collections.Counter()
for system in accounts:
    for rec in accounts[system]:
        mb[(system, rec["matched_by"])] += 1
for (system, how), n in sorted(mb.items()):
    print(f"  {system:<16} {how:<18} {n}")
print(f"\nFindings: {len(findings)}")
by_type = collections.Counter(f["finding_type"] for f in findings)
by_sev = collections.Counter(f["severity"] for f in findings)
by_sys = collections.Counter(f["system"] for f in findings)
for t in ["POST_EXIT_ACTIVITY", "LEAVER_ENABLED", "CONTRACTOR_EXPIRED", "EXCESS_ROLE",
          "DORMANT", "UNMATCHED_ACCOUNT", "UNREGISTERED_SERVICE", "ORPHANED_OWNER",
          "SOD_CONFLICT"]:
    print(f"  {t:<22} {by_type.get(t, 0)}")
print("By severity:", dict(by_sev))
print("By system:", dict(by_sys))
print("\nRows:")
for f in findings:
    print(f"{f['finding_id']} {f['rule_ref']:<6} {f['finding_type']:<22} {f['system']:<24} "
          f"{f['account']:<42} {f['person_id']}")
