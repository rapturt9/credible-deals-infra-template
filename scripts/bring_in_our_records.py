#!/usr/bin/env python3
"""Bring our public records/key/policy/docs into a fresh instance created from a template tag. PUBLIC copy only; refuses anything that looks like a private key.
Does not touch program/tests/scripts (those stay from the template tag).
Writes HASH_CHECK.json comparing every source ledger/history/proofs/keys file sha256."""
import hashlib, json, shutil, sys
from pathlib import Path

SRC = Path(sys.argv[1]).resolve()          # public copy of our records (infra_latest)
DST = Path(sys.argv[2]).resolve()          # fresh instance clone from template tag
TAG = sys.argv[3] if len(sys.argv) > 3 else "v0.0.1"
COMMIT = sys.argv[4] if len(sys.argv) > 4 else ""

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

def is_private_key(p: Path) -> bool:
    if p.suffix.lower() in (".pem", ".key", ".p12", ".pfx"):
        return True
    name = p.name.lower()
    if "private" in name and "pub" not in name and "public" not in name:
        return True
    try:
        head = p.read_bytes()[:80]
    except Exception:
        return True
    return b"PRIVATE KEY" in head or b"OPENSSH PRIVATE" in head

copied, removed = [], []
# 1. public records, proofs, keys, policy/docs from OUR public copy
for d in ("ledger", "history", "proofs", "keys", "docs"):
    for p in sorted((SRC / d).rglob("*")):
        if not p.is_file():
            continue
        if is_private_key(p):
            sys.exit(f"REFUSING private-looking file: {p}")
        rel = p.relative_to(SRC)
        t = DST / rel
        t.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, t)
        copied.append(str(rel))
for name in ("README.md", "KEY_POLICY.md", "HONESTY_POLICY.md", "llms.txt", "PUBLIC_COPY_MANIFEST.json", "infra_version.json"):
    p = SRC / name
    if p.exists():
        shutil.copy2(p, DST / name)
        copied.append(name)
# 2. remove template-only placeholders that our populated instance does not have
for rel in ("TEMPLATE.md", "keys/README.md", "keys/.gitkeep", "ledger/turn_chains/.gitkeep",
            "history/deals/.gitkeep", "history/records/.gitkeep", "history/turns/.gitkeep",
            "proofs/anchors/.gitkeep"):
    p = DST / rel
    if p.exists() and not (SRC / rel).exists():
        p.unlink(); removed.append(rel)
# 3. names for this instance: VERSION + pyproject version + infra_version.json
ver = TAG.lstrip("v")
(DST / "VERSION").write_text(ver + "\n", encoding="utf-8")
pp = DST / "pyproject.toml"
tx = pp.read_text(encoding="utf-8")
import re as _re
tx = _re.sub(r'(?m)^version = "[^"]+"', f'version = "{ver}"', tx, count=1)
pp.write_text(tx, encoding="utf-8")
manifest = json.loads((SRC / "infra_version.json").read_text())
import datetime
manifest["server_sha256"] = sha(DST / "credible_deals_infra" / "mcp_server.py")
manifest["recorded_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
manifest.pop("template", None); manifest.pop("note", None)
manifest["infra_version"] = ver
manifest["template_tag"] = TAG
manifest["template_commit"] = COMMIT
manifest["template_note"] = f"Instance of the credible-deals-infra template tag {TAG}; records, keys and docs are our own."
(DST / "infra_version.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
# 4. hash check every ledger/history/proofs/keys file (records, proofs, timestamps)
rows, diffs = [], []
for d in ("ledger", "history", "proofs", "keys"):
    for p in sorted((SRC / d).rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(SRC)
        s_src, s_dst = sha(p), sha(DST / rel) if (DST / rel).exists() else None
        rows.append({"path": str(rel), "sha256": s_src, "destination_sha256": s_dst, "same": s_src == s_dst})
        if s_src != s_dst:
            diffs.append(str(rel))
# what exists in instance under those dirs but not in source (expected: empty dirs / none)
extra = []
for d in ("ledger", "history", "proofs", "keys"):
    for p in sorted((DST / d).rglob("*")):
        if p.is_file() and not (SRC / p.relative_to(DST)).exists():
            extra.append(str(p.relative_to(DST)))
out = {
    "source": str(SRC), "instance": str(DST), "template_tag": TAG, "template_commit": COMMIT,
    "checked_files": len(rows), "same": sum(1 for r in rows if r["same"]), "diffs": diffs,
    "instance_only_files_under_record_dirs": extra,
    "copied_files": len(copied), "removed_template_placeholders": removed,
    "files": rows,
}
(DST / "HASH_CHECK.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
print(json.dumps({k: v for k, v in out.items() if k != "files"}, indent=2))
sys.exit(0 if not diffs else 1)
