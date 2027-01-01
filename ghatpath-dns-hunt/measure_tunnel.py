#!/usr/bin/env python3
"""Measure (do not publish) the data hidden in the cloudsync-backup.example TXT queries.

Reassembles the sequenced Base32 chunks from HQ-SRV-RPT01 in memory, decodes them,
and prints only aggregate measurements: byte sizes, column names, row count and the
travel-date range contained in the payload. No decoded rows are printed or written.
"""
import base64
import collections
import csv
import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "starter"))
from dnshunt import Leases, normalise_qname, open_text, parse_hq_line, registered_domain

BASE = Path(__file__).resolve().parent
HOST = "HQ-SRV-RPT01"
DOMAIN = "cloudsync-backup.example"


def main() -> int:
    leases = Leases(BASE / "network/dhcp_leases.csv", BASE / "network/assets.csv")
    chunks: dict[int, str] = {}
    txt_queries = 0
    with open_text(BASE / "logs/dns-hq.jsonl.gz") as f:
        for line in f:
            rec = parse_hq_line(line.rstrip("\n"))
            if rec is None or rec["qtype"] != "TXT":
                continue
            qname = normalise_qname(rec["qname"])
            if registered_domain(qname) != DOMAIN:
                continue
            if leases.host_at(rec["client"], rec["ts"]) != HOST:
                continue
            txt_queries += 1
            parts = qname.split(".")
            if parts[0] == "end":
                continue
            seq = int(parts[-5])  # ... . <seq> . k7q2 . t . cloudsync-backup . example
            chunks.setdefault(seq, "".join(parts[:-5]))

    stream = "".join(chunks[s] for s in sorted(chunks)).upper()
    stream += "=" * ((8 - len(stream) % 8) % 8)
    decoded = base64.b32decode(stream)

    # The decoded stream starts with a short "<name>.csv" label fused to the CSV header.
    cut = decoded.find(b".csv")
    start = cut + 4 if 0 <= cut <= 32 else 0
    payload = decoded[start:].decode("utf-8")
    rows = list(csv.DictReader(io.StringIO(payload)))

    print(f"host={HOST} domain={DOMAIN}")
    print(f"txt_queries={txt_queries} sequenced_chunks={len(chunks)} "
          f"seq_range={min(chunks)}-{max(chunks)}")
    print(f"decoded_total_bytes={len(decoded)} label_bytes={start} "
          f"csv_payload_bytes={len(decoded) - start}")
    print(f"data_rows={len(rows)} columns={','.join(rows[0].keys()) if rows else ''}")
    if rows and "travel_date" in rows[0]:
        print(f"travel_date_min={min(r['travel_date'] for r in rows)} "
              f"travel_date_max={max(r['travel_date'] for r in rows)}")
    print(f"routes={dict(collections.Counter(r['route'] for r in rows))}")
    print(f"channels={dict(collections.Counter(r['channel'] for r in rows))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
