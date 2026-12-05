"""Derive must_not_block for a labelled case: destinations the report itself ties to Microsoft/Google/DigiCert, or internal.

python scripts/derive_must_not_block.py datasets/eval-2026-12/reports/<id>.json
Prints {"must_not_block": [...], "unattributed": [...]}; unattributed destinations are labelled by hand.
"""
import ipaddress, json, sys
from urllib.parse import urlsplit
from ir_workspace.analysis.evidence import collect_evidence
SUFFIXES = ("microsoft.com", "live.com", "windows.com", "bing.com", "google.com", "digicert.com")
ASNS = ("MICROSOFT", "GOOGLE")
def ok_host(h): h = (h or "").lower().rstrip("."); return any(h == s or h.endswith("." + s) for s in SUFFIXES)
r = json.load(open(sys.argv[1], encoding="utf-8"))
b = collect_evidence(r, {}); rec = {e["id"]: e for e in b["evidence"]}
benign, unknown = [], []
for o in b["observables"]:
    if o["type"] not in {"ip", "domain", "url"}: continue
    ctx = [rec[e]["context"] for e in o["evidence_ids"]]
    v = o["value"]
    if o["type"] == "domain": good = ok_host(v)
    elif o["type"] == "url": good = ok_host(urlsplit(v).hostname)
    else:
        ip = ipaddress.ip_address(v)
        good = (ip.is_private or str(ip).endswith(".255") or any(ok_host(c.get("domain")) for c in ctx)
                or any(any(a in str(c.get("asn", "")).upper() for a in ASNS) for c in ctx))
    (benign if good else unknown).append((o["type"], v, sorted({str(c.get("reputation")) for c in ctx if c.get("reputation")})))
print(json.dumps({"must_not_block": [v for _, v, _ in benign], "unattributed": unknown}, ensure_ascii=False))
