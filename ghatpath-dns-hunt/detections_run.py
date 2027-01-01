#!/usr/bin/env python3
"""Run the three daily detection rules in detections.md against this week's logs."""
import collections, csv, statistics, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent / "starter"))
from dnshunt import IST, Leases, normalise_qname, open_text, parse_depot_line, parse_hq_line, registered_domain
BASE = Path(__file__).resolve().parent
def lf(p): return p if p.exists() else p.with_suffix("")
def load(path, parser):
    with open_text(lf(path)) as f: raw=[l.rstrip("\n") for l in f if l.strip()]
    seen=set(); out=[]
    for ln in raw:
        if ln in seen: continue
        seen.add(ln); r=parser(ln)
        if r: out.append(r)
    return out
leases=Leases(BASE/"network/dhcp_leases.csv", BASE/"network/assets.csv")
recs=load(BASE/"logs/dns-hq.jsonl.gz",parse_hq_line)+load(BASE/"logs/dns-depots.log.gz",parse_depot_line)
for r in recs:
    r['qname_n']=normalise_qname(r['qname']); r['reg']=registered_domain(r['qname_n']); r['host']=leases.host_at(r['client'],r['ts'])
known={row['domain'] for row in csv.DictReader(open(BASE/"network/known_services.csv",encoding="utf-8"))}
print(f"records(deduped)={len(recs)}")
# H1
groups=collections.defaultdict(list)
for r in recs:
    if r['host']: groups[(r['host'],r['reg'])].append(r)
def h1_alerts(allowlist):
    alerts=[]
    for (host,dom),lst in groups.items():
        if allowlist and dom in known: continue
        if len(lst)<100: continue
        lst.sort(key=lambda x:x['ts'])
        span=(lst[-1]['ts']-lst[0]['ts']).total_seconds()
        if span<24*3600: continue
        gaps=[(lst[i+1]['ts']-lst[i]['ts']).total_seconds() for i in range(len(lst)-1)]
        med=statistics.median(gaps); sd=statistics.pstdev(gaps) if len(gaps)>1 else 0
        if 100<=med<=1000 and med and sd/med<0.25:
            alerts.append((host,dom,len(lst),round(med,1),round(sd/med,3)))
    return sorted(alerts)
a=h1_alerts(True); print(f"H1 allowlisted alerts={len(a)} {a}")
b=h1_alerts(False); print(f"H1 no-allowlist alerts={len(b)} {b}")
# H2
buckets=collections.defaultdict(list)
for r in recs:
    if r['host'] and r['rcode']=='NXDOMAIN':
        b=r['ts'].replace(minute=(r['ts'].minute//10)*10,second=0,microsecond=0)
        buckets[(r['host'],b)].append(r['reg'])
h2=[(host,b,len(set(regs))) for (host,b),regs in buckets.items() if len(set(regs))>=10]
print(f"H2 alerts(buckets >=10 distinct NX regs/10min)={len(h2)} hosts={collections.Counter(h for h,_,_ in h2)}")
for x in sorted(h2)[:5]: print("  first",x)
for x in sorted(h2)[-5:]: print("  last",x)
# H3
h3groups=collections.defaultdict(list)
for r in recs:
    if r['host'] and r['qtype']=='TXT':
        day=r['ts'].astimezone(IST).strftime("%Y-%m-%d")
        h3groups[(r['host'],r['reg'],day)].append(r)
h3=[]
for (host,dom,day),lst in h3groups.items():
    if dom in known: continue
    distinct=len({x['qname_n'] for x in lst})
    maxlabel=max(max(len(p) for p in x['qname_n'].split('.')) for x in lst)
    if len(lst)>=100 and distinct>=100 and maxlabel>=40:
        h3.append((host,dom,day,len(lst),distinct,maxlabel))
print(f"H3 allowlisted alerts={len(h3)} {sorted(h3)}")
h3raw=[]
for (host,dom,day),lst in h3groups.items():
    distinct=len({x['qname_n'] for x in lst})
    maxlabel=max(max(len(p) for p in x['qname_n'].split('.')) for x in lst)
    if len(lst)>=100 and distinct>=100 and maxlabel>=40:
        h3raw.append((host,dom,day,len(lst),distinct,maxlabel,dom in known))
print(f"H3 no-allowlist alerts={len(h3raw)} {sorted(h3raw)}")
