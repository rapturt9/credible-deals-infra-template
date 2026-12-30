#!/usr/bin/env python3
"""Show what was done on which version, from the signed records (deal, date, infra version, policy version)."""
import argparse, json
from pathlib import Path
ap=argparse.ArgumentParser(); ap.add_argument("--repo",default="."); ap.add_argument("--json",action="store_true"); a=ap.parse_args()
root=Path(a.repo); rows=[]
for p in sorted((root/"ledger").glob("*.jsonl")):
    if p.name=="policy_changelog.jsonl": continue
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip(): continue
        r=json.loads(line)
        rows.append({"file":p.name,"deal":r.get("deal_id") or r.get("record_id") or r.get("dispute_id") or r.get("conv_id") or "",
                     "date":r.get("recorded_utc") or r.get("created_utc") or "", "infra_version":r.get("infra_version",""),
                     "policy_version":r.get("policy_version",""), "status":r.get("status") or r.get("record_type") or ""})
rows.sort(key=lambda x:(x["date"], x["deal"]))
if a.json: print(json.dumps({"rows":rows},indent=1))
else:
    print("deal\tdate\tinfra_version\tpolicy_version\tstatus")
    for r in rows: print(f"{r['deal']}\t{r['date']}\t{r['infra_version']}\t{r['policy_version']}\t{r['status']}")
