"""The triage pipeline: VULN-POLICY.md sections 4 to 11.

Suggested order of work (each step can be unit-tested on its own):
    1. is_affected            - ranges and explicit versions (VERSION-RULES.md section 5)
    2. exploitation           - exploited.csv / exploit_maturity.csv, any ID of the group, date rule
    3. vex_decision           - which statement applies, valid or invalid
    4. priority               - the 8-row table plus the mission-critical raise
    5. ticket_decision        - NEW / EXISTING / REOPEN / EXCEPTION_* and the dates
    6. upgrade_target         - lowest safe, non-pre-release version above the installed one
    7. run                    - glue everything together and write the four files in out/
"""
from __future__ import annotations

import csv
import json
import re
from collections import defaultdict
from datetime import date, timedelta
from functools import cmp_to_key
from pathlib import Path

from . import versions
from .cvss import base_score, severity_band
from .feeds import alias_groups, load_opa, load_sec
from .purl import package_name, parse_purl
from .sbom import load_components

PLAN_DATE = date(2026, 12, 1)
SLA_DAYS = {1: 7, 2: 30, 3: 90, 4: 180}

FINDINGS_COLUMNS = ["app", "component", "ecosystem", "installed_version", "advisory_id", "aliases", "cvss_score",
                    "severity_band", "exploitation", "exposure", "criticality", "vex_status", "priority", "ticket_id",
                    "ticket_action", "first_detected", "due_date", "overdue"]
CLOSE_COLUMNS = ["ticket_id", "app", "component", "advisory_id", "reason"]
UPGRADE_COLUMNS = ["app", "component", "ecosystem", "installed_version", "target_version", "advisories_fixed",
                   "highest_priority", "major_upgrade"]

ALLOWED_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}


def _cmp(ecosystem: str, a: str, b: str) -> int:
    return versions.compare(ecosystem, a, b)


def _parse_date(value) -> date | None:
    if value is None or value == "":
        return None
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value))


def is_affected(advisory: dict, ecosystem: str, package: str, version: str) -> bool:
    if advisory.get("ecosystem") != ecosystem:
        return False
    if versions.normalise_name(ecosystem, advisory.get("package", "")) != versions.normalise_name(ecosystem, package):
        return False
    for listed in advisory.get("versions", []) or []:
        if _cmp(ecosystem, version, listed) == 0:
            return True
    for rng in advisory.get("ranges", []) or []:
        introduced = rng.get("introduced") or "0"
        if _cmp(ecosystem, version, introduced) < 0:
            continue
        fixed = rng.get("fixed") or None
        last = rng.get("last_affected") or None
        if fixed is None and last is None:
            return True
        if fixed is not None and _cmp(ecosystem, version, fixed) < 0:
            return True
        if last is not None and _cmp(ecosystem, version, last) <= 0:
            return True
    return False


def exploitation(group_ids: list[str], exploited_rows: list[dict], maturity_rows: list[dict],
                 plan_date: date = PLAN_DATE) -> str:
    """Return "active", "poc" or "none"."""
    ids = set(group_ids)
    for row in exploited_rows or []:
        if row.get("advisory_id") in ids:
            added = _parse_date(row.get("date_added"))
            if added is not None and added <= plan_date:
                return "active"
    for row in maturity_rows or []:
        if row.get("advisory_id") in ids and (row.get("maturity") or "").strip().lower() == "poc":
            return "poc"
    return "none"


def _statement_vuln_id(stmt: dict) -> str | None:
    vuln = stmt.get("vulnerability")
    if isinstance(vuln, dict):
        return vuln.get("name") or vuln.get("id")
    return stmt.get("vulnerability") or stmt.get("advisory_id") or stmt.get("name") or stmt.get("id")


def _statement_urls(stmt: dict) -> list[str]:
    urls: list[str] = []
    for prod in stmt.get("products", []) or []:
        if not isinstance(prod, dict):
            continue
        for sub in prod.get("subcomponents", []) or []:
            if isinstance(sub, dict):
                url = sub.get("@id") or sub.get("id") or sub.get("purl")
            else:
                url = sub
            if url:
                urls.append(str(url))
    for sub in stmt.get("subcomponents", []) or []:
        if isinstance(sub, dict):
            url = sub.get("@id") or sub.get("id") or sub.get("purl")
        else:
            url = sub
        if url:
            urls.append(str(url))
    single = stmt.get("subcomponent") or stmt.get("component_purl")
    if single:
        urls.append(str(single))
    return urls


def _statement_for_app(stmt: dict, app: str) -> bool:
    products = stmt.get("products", []) or []
    app_ids = []
    for prod in products:
        if isinstance(prod, dict):
            pid = prod.get("@id") or prod.get("id")
            if pid and str(pid).startswith("app:"):
                app_ids.append(str(pid)[4:])
    return not app_ids or app in app_ids


def vex_decision(app: str, ecosystem: str, package: str, version: str, group_ids: list[str],
                 statements: list[dict]) -> str:
    """Return "not_affected", "invalid", "affected", "under_investigation" or "none"."""
    ids = set(group_ids)
    applicable = []
    for stmt in statements or []:
        if not isinstance(stmt, dict):
            continue
        if _statement_vuln_id(stmt) not in ids:
            continue
        if not _statement_for_app(stmt, app):
            continue
        for url in _statement_urls(stmt):
            try:
                p = parse_purl(url)
            except Exception:
                continue
            if p["ecosystem"] != ecosystem:
                continue
            if package_name(p) != versions.normalise_name(ecosystem, package):
                continue
            if p["version"] is None or _cmp(ecosystem, p["version"], version) != 0:
                continue
            applicable.append(stmt)
            break
    if not applicable:
        return "none"
    statuses = [(stmt.get("status") or stmt.get("vex_status") or "").strip().lower() for stmt in applicable]
    for stmt, status in zip(applicable, statuses):
        if status == "not_affected" and (stmt.get("justification") or "").strip() in ALLOWED_JUSTIFICATIONS:
            return "not_affected"
    for stmt, status in zip(applicable, statuses):
        if status == "not_affected":
            return "invalid"
    if "affected" in statuses:
        return "affected"
    if "under_investigation" in statuses:
        return "under_investigation"
    return "none"


def priority(exploitation_level: str, exposure: str, band: str, criticality: str) -> int:
    """Return 1, 2, 3 or 4."""
    if exploitation_level == "active" and exposure in ("internet", "partner"):
        result = 1
    elif exploitation_level == "active" and band == "critical":
        result = 1
    elif exploitation_level == "active":
        result = 2
    elif exploitation_level == "poc" and exposure == "internet" and band in ("critical", "high"):
        result = 2
    elif band == "critical" and exposure in ("internet", "partner"):
        result = 2
    elif band in ("critical", "high"):
        result = 3
    elif exploitation_level == "poc":
        result = 3
    else:
        result = 4
    if criticality == "mission-critical" and result == 3:
        result = 2
    elif criticality == "mission-critical" and result == 4:
        result = 3
    return result


def ticket_decision(ticket: dict | None, plan_date: date = PLAN_DATE) -> tuple[str, date | None]:
    """Return (ticket_action, first_detected) for an actionable finding."""
    if ticket is None:
        return ("NEW", plan_date)
    status = (ticket.get("status") or "").strip().lower()
    opened = _parse_date(ticket.get("opened_on"))
    if status == "open":
        return ("EXISTING", opened)
    if status == "fixed":
        return ("REOPEN", plan_date)
    if status == "risk_accepted":
        until = _parse_date(ticket.get("exception_until"))
        if until is not None and until >= plan_date:
            return ("EXCEPTION_ACTIVE", opened)
        return ("EXCEPTION_EXPIRED", plan_date)
    return ("NEW", plan_date)


def upgrade_target(ecosystem: str, package: str, installed: str, releases: list[str],
                   advisories_for_package: list[dict]) -> str | None:
    candidates = []
    for version in releases or []:
        if _cmp(ecosystem, version, installed) <= 0:
            continue
        if versions.is_prerelease(ecosystem, version):
            continue
        candidates.append(version)
    candidates.sort(key=cmp_to_key(lambda a, b: _cmp(ecosystem, a, b)))
    for candidate in candidates:
        if not any(is_affected(adv, ecosystem, package, candidate) for adv in advisories_for_package or []):
            return candidate
    return None


def _is_major_upgrade(ecosystem: str, installed: str, target: str) -> bool:
    if ecosystem == "jsreg":
        return versions._semver_parts(installed)[0][0] != versions._semver_parts(target)[0][0]
    if ecosystem == "pyreg":
        def first_release(v: str) -> int:
            s = v.strip()
            if "!" in s:
                s = s.split("!", 1)[1]
            m = re.match(r"\d+", s)
            return int(m.group(0)) if m else 0
        return first_release(installed) != first_release(target)
    if ecosystem == "osdeb":
        ei, ui, _ = versions._deb_parts(installed)
        et, ut, _ = versions._deb_parts(target)
        if ei != et:
            return True
        def first_no(u: str):
            m = re.match(r"\d+", u)
            return int(m.group(0)) if m else u
        return first_no(ui) != first_no(ut)
    return False


def _read_csv(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def _write_csv(path: Path, columns: list[str], rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({c: row.get(c, "") for c in columns})


def _unique_components(kit: Path, assets: list[dict]) -> tuple[list[dict], list[str]]:
    unique: list[dict] = []
    for asset in assets:
        app = asset["app"]
        _, comps = load_components(kit / asset["sbom_file"])
        for comp in comps:
            purl = comp.get("purl")
            if purl:
                parsed = parse_purl(purl)
                ecosystem = parsed["ecosystem"]
                name = package_name(parsed)
                version = parsed["version"] or comp.get("version")
            else:
                continue
            candidate = {
                "app": app,
                "component": name,
                "ecosystem": ecosystem,
                "installed_version": version,
            }
            duplicate = False
            for existing in unique:
                if (existing["app"], existing["ecosystem"], existing["component"]) != (app, ecosystem, name):
                    continue
                ev, cv = existing["installed_version"], version
                if ev is None or cv is None:
                    if ev is None and cv is None:
                        duplicate = True
                        break
                    continue
                if _cmp(ecosystem, cv, ev) == 0:
                    duplicate = True
                    break
            if not duplicate:
                unique.append(candidate)
    unversioned = sorted({f"{c['app']}:{c['component']}" for c in unique if not c["installed_version"]})
    return unique, unversioned


def run(kit: Path, out: Path) -> dict:
    """Read the kit, write out/findings.csv, out/tickets_to_close.csv, out/upgrade_plan.csv
    and out/summary.json. Return the summary dict."""
    kit = Path(kit)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)

    assets = _read_csv(kit / "assets.csv")
    asset_by_app = {row["app"]: row for row in assets}
    components, unversioned = _unique_components(kit, assets)

    records = load_opa(kit / "advisories" / "opa-feed.json") + load_sec(kit / "advisories" / "sec-bulletins.csv")
    groups_map = alias_groups(records)
    record_by_id: dict[str, dict] = {}
    for rec in records:
        record_by_id.setdefault(rec["id"], rec)

    groups: dict[str, dict] = {}
    id_to_primary: dict[str, str] = {}
    withdrawn_skipped = 0
    for primary, ids in groups_map.items():
        record = record_by_id.get(primary)
        if record is None:  # defensive: fall back to the first record in the group
            record = next((record_by_id[i] for i in ids if i in record_by_id), None)
        withdrawn = bool(record and record.get("withdrawn"))
        if withdrawn:
            withdrawn_skipped += 1
        groups[primary] = {"primary": primary, "ids": ids, "record": record, "withdrawn": withdrawn}
        for i in ids:
            id_to_primary[i] = primary

    groups_by_package: dict[tuple[str, str], list[dict]] = defaultdict(list)
    advisories_by_package: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for group in groups.values():
        record = group["record"]
        if record is None or group["withdrawn"]:
            continue
        key = (record["ecosystem"], versions.normalise_name(record["ecosystem"], record["package"]))
        groups_by_package[key].append(group)
        advisories_by_package[key].append(record)

    exploited_rows = _read_csv(kit / "advisories" / "exploited.csv")
    maturity_rows = _read_csv(kit / "advisories" / "exploit_maturity.csv")
    tickets = _read_csv(kit / "tickets" / "tickets_last_quarter.csv")
    tickets_by_app_group: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for ticket in tickets:
        primary = id_to_primary.get(ticket.get("advisory_id"), ticket.get("advisory_id"))
        tickets_by_app_group[(ticket.get("app"), primary)].append(ticket)
    for lst in tickets_by_app_group.values():
        lst.sort(key=lambda t: t.get("ticket_id", ""))

    releases_by_package: dict[tuple[str, str], list[str]] = defaultdict(list)
    for row in _read_csv(kit / "registry" / "releases.csv"):
        eco = row["ecosystem"].strip()
        pkg = versions.normalise_name(eco, row["package"])
        version = row["version"].strip()
        if version and version not in releases_by_package[(eco, pkg)]:
            releases_by_package[(eco, pkg)].append(version)

    statements_by_app: dict[str, list[dict]] = {}
    vex_dir = kit / "vex"
    if vex_dir.is_dir():
        for asset in assets:
            app = asset["app"]
            path = vex_dir / f"{app}.vex.json"
            if path.is_file():
                doc = json.loads(path.read_text(encoding="utf-8"))
                statements_by_app[app] = doc.get("statements", []) or []

    def match_ticket(app: str, ecosystem: str, component: str, primary: str):
        for ticket in tickets_by_app_group.get((app, primary), []):
            if versions.normalise_name(ecosystem, ticket.get("component", "")) == component:
                return ticket
        return None

    findings: list[dict] = []
    for comp in components:
        version = comp["installed_version"]
        if not version:
            continue
        app, ecosystem, name = comp["app"], comp["ecosystem"], comp["component"]
        asset = asset_by_app[app]
        for group in groups_by_package.get((ecosystem, name), []):
            record = group["record"]
            if not is_affected(record, ecosystem, name, version):
                continue
            primary = group["primary"]
            aliases = [i for i in group["ids"] if i != primary]
            vector = record.get("vector")
            if vector:
                score_value = base_score(vector)
                score_text = f"{score_value:.1f}"
                band = severity_band(score_value)
            else:
                score_text = ""
                band = severity_band(None)
            expl = exploitation(group["ids"], exploited_rows, maturity_rows, PLAN_DATE)
            vstatus = vex_decision(app, ecosystem, name, version, group["ids"], statements_by_app.get(app, []))
            ticket = match_ticket(app, ecosystem, name, primary)
            if vstatus == "not_affected":
                priority_text = "-"
                ticket_action = "NOT_AFFECTED"
                first_text = ""
                due_text = ""
                overdue_text = "no"
            else:
                p = priority(expl, asset["exposure"], band, asset["criticality"])
                priority_text = f"P{p}"
                ticket_action, first_detected = ticket_decision(ticket, PLAN_DATE)
                first_text = first_detected.isoformat() if first_detected else ""
                if ticket_action == "EXCEPTION_ACTIVE" or first_detected is None:
                    due_text = ""
                else:
                    due_text = (first_detected + timedelta(days=SLA_DAYS[p])).isoformat()
                overdue_text = "yes" if due_text and date.fromisoformat(due_text) < PLAN_DATE else "no"
            findings.append({
                "app": app,
                "component": name,
                "ecosystem": ecosystem,
                "installed_version": version,
                "advisory_id": primary,
                "aliases": ";".join(aliases),
                "cvss_score": score_text,
                "severity_band": band,
                "exploitation": expl,
                "exposure": asset["exposure"],
                "criticality": asset["criticality"],
                "vex_status": vstatus,
                "priority": priority_text,
                "ticket_id": ticket.get("ticket_id", "") if ticket else "",
                "ticket_action": ticket_action,
                "first_detected": first_text,
                "due_date": due_text,
                "overdue": overdue_text,
            })

    findings.sort(key=lambda r: (r["app"], r["component"], r["installed_version"], r["advisory_id"]))

    actionable = [r for r in findings if r["ticket_action"] != "NOT_AFFECTED"]
    by_component: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for row in actionable:
        by_component[(row["app"], row["component"], row["installed_version"])].append(row)

    upgrades: list[dict] = []
    for (app, component, installed), rows in by_component.items():
        ecosystem = rows[0]["ecosystem"]
        target = upgrade_target(
            ecosystem,
            component,
            installed,
            releases_by_package.get((ecosystem, component), []),
            advisories_by_package.get((ecosystem, component), []),
        )
        upgrades.append({
            "app": app,
            "component": component,
            "ecosystem": ecosystem,
            "installed_version": installed,
            "target_version": target or "none",
            "advisories_fixed": 0 if target is None else len(rows),
            "highest_priority": min(r["priority"] for r in rows),
            "major_upgrade": "" if target is None else ("yes" if _is_major_upgrade(ecosystem, installed, target) else "no"),
        })
    upgrades.sort(key=lambda r: (r["app"], r["component"], r["installed_version"]))

    actionable_ticket_ids = {r["ticket_id"] for r in actionable if r["ticket_id"]}
    not_affected_ticket_ids = {r["ticket_id"] for r in findings if r["ticket_action"] == "NOT_AFFECTED" and r["ticket_id"]}
    to_close: list[dict] = []
    for ticket in tickets:
        if (ticket.get("status") or "").strip().lower() not in ("open", "risk_accepted"):
            continue
        tid = ticket.get("ticket_id", "")
        if tid in actionable_ticket_ids:
            continue
        primary = id_to_primary.get(ticket.get("advisory_id"), ticket.get("advisory_id"))
        group = groups.get(primary)
        if group is not None and group["withdrawn"]:
            reason = "advisory_withdrawn"
        elif tid in not_affected_ticket_ids:
            reason = "vex_not_affected"
        else:
            reason = "no_longer_present"
        to_close.append({
            "ticket_id": tid,
            "app": ticket.get("app", ""),
            "component": ticket.get("component", ""),
            "advisory_id": ticket.get("advisory_id", ""),
            "reason": reason,
        })
    to_close.sort(key=lambda r: r["ticket_id"])

    summary = {
        "plan_date": PLAN_DATE.isoformat(),
        "apps": len(assets),
        "components_total": len(components),
        "unversioned_components": unversioned,
        "advisories_loaded": len(groups),
        "withdrawn_skipped": withdrawn_skipped,
        "findings_total": len(findings),
        "by_priority": {f"P{i}": sum(1 for r in actionable if r["priority"] == f"P{i}") for i in (1, 2, 3, 4)},
        "not_affected_by_vex": sum(1 for r in findings if r["ticket_action"] == "NOT_AFFECTED"),
        "invalid_vex_statements": len({(r["app"], r["component"], r["installed_version"], r["advisory_id"])
                                       for r in findings if r["vex_status"] == "invalid"}),
        "overdue": sum(1 for r in actionable if r["overdue"] == "yes"),
        "tickets_to_close": len(to_close),
        "by_app": {asset["app"]: sum(1 for r in actionable if r["app"] == asset["app"]) for asset in assets},
    }

    _write_csv(out / "findings.csv", FINDINGS_COLUMNS, findings)
    _write_csv(out / "tickets_to_close.csv", CLOSE_COLUMNS, to_close)
    _write_csv(out / "upgrade_plan.csv", UPGRADE_COLUMNS, upgrades)
    with open(out / "summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")
    return summary
