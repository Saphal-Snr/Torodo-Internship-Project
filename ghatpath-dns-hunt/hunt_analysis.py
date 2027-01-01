#!/usr/bin/env python3
"""Exploratory measurements for the Ghatpath DNS hunt (16-22 Nov 2026).

Loads both resolver logs (plain or .gz), removes exact duplicate lines,
parses with starter/dnshunt.py, normalises names, attributes every record
to a hostname with Leases.host_at(), then prints the measurements used to
test H1-H4. Run from the repo folder:  python3 hunt_analysis.py
"""
import collections
import csv
import math
import statistics
import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "starter"))
from dnshunt import (IST, Leases, normalise_qname, open_text, parse_depot_line,
                     parse_hq_line, registered_domain, shannon_entropy)

BASE = Path(__file__).resolve().parent
LOG_FILES = [("hq", BASE / "logs" / "dns-hq.jsonl.gz", parse_hq_line),
             ("depot", BASE / "logs" / "dns-depots.log.gz", parse_depot_line)]


def find_log(path):
    """Accept the .gz kit file or the decompressed file the user uploaded."""
    if path.exists():
        return path
    plain = path.with_suffix("")
    return plain if plain.exists() else None


def load_all():
    leases = Leases(BASE / "network" / "dhcp_leases.csv", BASE / "network" / "assets.csv")
    records, report = [], []
    for source, path, parser in LOG_FILES:
        found = find_log(path)
        if found is None:
            report.append(f"{source}: MISSING ({path.name})")
            continue
        with open_text(found) as f:
            raw = [ln.rstrip("\n") for ln in f if ln.strip()]
        seen, deduped = set(), []
        for ln in raw:
            if ln not in seen:
                seen.add(ln)
                deduped.append(ln)
        parsed, damaged = [], 0
        for ln in deduped:
            rec = parser(ln)
            if rec is None:
                damaged += 1
            else:
                parsed.append(rec)
        for r in parsed:
            r["qname_n"] = normalise_qname(r["qname"])
            r["reg"] = registered_domain(r["qname_n"])
            r["host"] = leases.host_at(r["client"], r["ts"])
            r["ist"] = r["ts"].astimezone(IST)
        report.append(f"{source}: file={found.name} raw={len(raw)} "
                      f"exact_duplicates_removed={len(raw)-len(deduped)} "
                      f"parsed={len(parsed)} damaged={damaged} "
                      f"unattributed={sum(1 for r in parsed if not r['host'])}")
        records += parsed
    return records, report


def fmt(dt):
    return dt.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S")


def main():
    records, report = load_all()
    known = {r["domain"] for r in csv.DictReader(
        open(BASE / "network" / "known_services.csv", encoding="utf-8"))}
    print("== LOAD REPORT ==")
    print("\n".join(report))
    print(f"total deduped records: {len(records)}")
    if records:
        print(f"window IST: {fmt(min(r['ts'] for r in records))} .. "
              f"{fmt(max(r['ts'] for r in records))}")

    print("\n== TOP 20 REGISTERED DOMAINS (all logs) ==")
    for dom, n in collections.Counter(r["reg"] for r in records).most_common(20):
        hosts = collections.Counter(r["host"] for r in records if r["reg"] == dom)
        print(f"{n:7d}  {dom:<32} hosts={len(hosts)} known={dom in known} top={hosts.most_common(2)}")

    print("\n== TOP 15 HOSTNAMES ==")
    for h, n in collections.Counter(r["host"] for r in records).most_common(15):
        print(f"{n:7d}  {h}")

    print("\n== TOP UNKNOWN DOMAINS (known_services.csv removed) ==")
    unk = collections.Counter(r["reg"] for r in records if r["reg"] not in known)
    for dom, n in unk.most_common(20):
        hosts = collections.Counter(r["host"] for r in records if r["reg"] == dom)
        print(f"{n:7d}  {dom:<32} hosts={len(hosts)} {hosts.most_common(2)}")

    print("\n== H1 CANDIDATES: host+domain repeated >=100x (median gap, spread) ==")
    groups = collections.defaultdict(list)
    for r in records:
        if r["host"]:
            groups[(r["host"], r["reg"])].append(r)
    cands = []
    for (host, dom), lst in groups.items():
        if len(lst) < 100:
            continue
        lst.sort(key=lambda x: x["ts"])
        gaps = [(lst[i + 1]["ts"] - lst[i]["ts"]).total_seconds() for i in range(len(lst) - 1)]
        hours = {x["ist"].hour for x in lst}
        med = statistics.median(gaps) if gaps else 0
        sd = statistics.pstdev(gaps) if len(gaps) > 1 else 0
        cands.append((len(lst), host, dom, len({x['qname_n'] for x in lst}),
                      round(med, 1), round(sd / med, 3) if med else 0, len(hours),
                      fmt(lst[0]["ts"]), fmt(lst[-1]["ts"]), dom in known))
    for row in sorted(cands, reverse=True)[:30]:
        print(f"n={row[0]:5d} {row[1]:<16} {row[2]:<32} qnames={row[3]} median_gap={row[4]} "
              f"cv={row[5]} active_hours={row[6]} {row[7]}..{row[8]} known={row[9]}")

    print("\n== H2 CANDIDATES: NXDOMAIN bursts per host per 10-min bucket ==")
    buckets = collections.defaultdict(list)
    for r in records:
        if r["rcode"] == "NXDOMAIN" and r["host"]:
            b = r["ts"].replace(minute=(r["ts"].minute // 10) * 10, second=0, microsecond=0)
            buckets[(r["host"], b)].append(r)
    bursts = []
    for (host, b), lst in buckets.items():
        bursts.append((len({x["qname_n"] for x in lst}), len(lst), host, fmt(b),
                       len({x["reg"] for x in lst})))
    for row in sorted(bursts, reverse=True)[:20]:
        print(f"distinct_nx={row[0]:4d} queries={row[1]:4d} {row[2]:<16} bucket_IST={row[3]} regs={row[4]}")
    print("NXDOMAIN by host+reg (top):")
    nx = collections.Counter((r["host"], r["reg"]) for r in records if r["rcode"] == "NXDOMAIN")
    for (host, dom), n in nx.most_common(15):
        dn = len({r["qname_n"] for r in records
                  if r["host"] == host and r["reg"] == dom and r["rcode"] == "NXDOMAIN"})
        print(f"  {n:5d} {host:<16} {dom:<32} distinct_nx_qnames={dn}")

    print("\n== H3 CANDIDATES: host+registered domain with long/unique sub-names ==")
    h3 = []
    for (host, dom), lst in groups.items():
        if len(lst) < 20:
            continue
        maxlen = max(len(x["qname_n"]) for x in lst)
        maxlabel = max(max(len(p) for p in x["qname_n"].split(".")) for x in lst)
        txt = sum(1 for x in lst if x["qtype"] == "TXT")
        h3.append((len({x["qname_n"] for x in lst}), maxlen, maxlabel, txt, len(lst), host, dom, dom in known))
    for row in sorted(h3, reverse=True)[:25]:
        print(f"distinct={row[0]:5d} max_qname_len={row[1]:3d} max_label={row[2]:3d} TXT={row[3]:4d} "
              f"n={row[4]:5d} {row[5]:<16} {row[6]:<32} known={row[7]}")

    print("\n== H4 CANDIDATES: registered domains seen by exactly ONE host ==")
    bydom = collections.defaultdict(list)
    for r in records:
        if r["host"]:
            bydom[r["reg"]].append(r)
    singles = []
    for dom, lst in bydom.items():
        hosts = {x["host"] for x in lst}
        if len(hosts) == 1:
            singles.append((len(lst), dom, next(iter(hosts)), fmt(min(x["ts"] for x in lst)),
                            fmt(max(x["ts"] for x in lst)), dom in known))
    for row in sorted(singles, reverse=True)[:40]:
        print(f"n={row[0]:5d} {row[1]:<34} host={row[2]:<16} {row[3]}..{row[4]} known={row[5]}")

    print("\n== LOG GAPS: largest gaps between consecutive queries (all records) ==")
    ordered = sorted(records, key=lambda x: x["ts"])
    gaps = [((ordered[i + 1]["ts"] - ordered[i]["ts"]).total_seconds(),
             fmt(ordered[i]["ts"]), fmt(ordered[i + 1]["ts"])) for i in range(len(ordered) - 1)]
    for gap, a, b in sorted(gaps, reverse=True)[:10]:
        print(f"gap_s={gap:.0f}  {a} -> {b}")


if __name__ == "__main__":
    main()
