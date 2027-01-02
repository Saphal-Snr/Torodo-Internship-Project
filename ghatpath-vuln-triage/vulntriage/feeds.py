"""Load the two advisory feeds into one shape.

Every advisory becomes a dict:
    {"id", "source": "OPA"|"SEC", "ecosystem", "package", "aliases": [..],
     "withdrawn": bool, "vector": str|None,
     "ranges": [{"introduced", "fixed", "last_affected"}, ...],   # fixed / last_affected may be None
     "versions": [..]}
"""
from __future__ import annotations

import csv
import json
from pathlib import Path


def load_opa(path: Path) -> list[dict]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for rec in doc["advisories"]:
        for aff in rec["affected"]:
            ranges = []
            for rg in aff.get("ranges", []):
                r = {"introduced": "0", "fixed": None, "last_affected": None}
                for event in rg["events"]:
                    r.update(event)
                ranges.append(r)
            vector = None
            for sev in rec.get("severity", []):
                if sev.get("type") == "CVSS_V3":
                    vector = sev["score"]
            out.append({"id": rec["id"], "source": "OPA", "ecosystem": aff["package"]["ecosystem"],
                        "package": aff["package"]["name"], "aliases": list(rec.get("aliases", [])),
                        "withdrawn": bool(rec.get("withdrawn")), "vector": vector,
                        "ranges": ranges, "versions": list(aff.get("versions", []))})
    return out


def load_sec(path: Path) -> list[dict]:
    """sec-bulletins.csv: one row per range; a bulletin can have several rows."""
    merged: dict[str, dict] = {}
    order: list[str] = []
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            bid = row["bulletin_id"].strip()
            if bid not in merged:
                merged[bid] = {
                    "id": bid,
                    "source": "SEC",
                    "ecosystem": row["ecosystem"].strip(),
                    "package": row["package"].strip(),
                    "aliases": [],
                    "withdrawn": False,
                    "vector": None,
                    "ranges": [],
                    "versions": [],
                }
                order.append(bid)
            rec = merged[bid]
            for alias in (row.get("aliases") or "").split(";"):
                alias = alias.strip()
                if alias and alias not in rec["aliases"]:
                    rec["aliases"].append(alias)
            if (row.get("status") or "").strip().lower() == "withdrawn":
                rec["withdrawn"] = True
            vector = (row.get("cvss_vector") or "").strip()
            if vector and rec["vector"] is None:
                rec["vector"] = vector
            rec["ranges"].append({
                "introduced": (row.get("introduced") or "").strip() or "0",
                "fixed": (row.get("fixed") or "").strip() or None,
                "last_affected": (row.get("last_affected") or "").strip() or None,
            })
    return [merged[bid] for bid in order]


def alias_groups(advisories: list[dict]) -> dict[str, list[str]]:
    """Return {primary_id: [every id in the group]} (VULN-POLICY.md section 3).

    Groups are the connected components of the "lists the other as an alias"
    relation, so chains (A-B, B-C) form one group and IDs with no record of
    their own still belong to a group. The primary ID is the lowest OPA- ID
    in the group, or the lowest SEC- ID when the group has no OPA- ID.
    """
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        root = x
        while parent[root] != root:
            root = parent[root]
        while parent[x] != root:
            parent[x], x = root, parent[x]
        return root

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for adv in advisories:
        find(adv["id"])
        for alias in adv.get("aliases", []):
            union(adv["id"], alias)

    groups: dict[str, set[str]] = {}
    for node in list(parent):
        groups.setdefault(find(node), set()).add(node)

    out: dict[str, list[str]] = {}
    for members in groups.values():
        opa = sorted(x for x in members if x.startswith("OPA-"))
        sec = sorted(x for x in members if x.startswith("SEC-"))
        primary = opa[0] if opa else (sec[0] if sec else sorted(members)[0])
        out[primary] = sorted(members)
    return dict(sorted(out.items()))
