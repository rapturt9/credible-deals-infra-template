#!/usr/bin/env python3
"""Write HONESTY_POLICY.md and all current-policy pins in one repository from ONE policy source file.

Usage: python3 scripts/sync_policy.py PATH/TO/POLICY_SOURCE.md [--repo REPO_ROOT]

Updates: HONESTY_POLICY.md, docs/HONESTY_POLICY_v<ver>.sha256, DEFAULT_POLICY_VERSION and
DEFAULT_HONESTY_POLICY in credible_deals_infra/policy.py (if present), infra_version.json policy fields,
llms.txt and site/index.html policy version/hash.
"""
from __future__ import annotations
import hashlib, json, re, sys
from pathlib import Path

VER_RX = re.compile(r"^# Honesty Policy \(([0-9]+\.[0-9]+\.[0-9]+)\)\s*$", re.M)


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__); return 2
    src = Path(argv[1])
    root = Path(argv[argv.index("--repo") + 1]) if "--repo" in argv else Path(".")
    raw = src.read_bytes()
    text = raw.decode("utf-8")
    m = VER_RX.search(text)
    if not m:
        raise SystemExit("source heading must be '# Honesty Policy (X.Y.Z)'")
    ver = m.group(1)
    sha = hashlib.sha256(raw).hexdigest()
    (root / "HONESTY_POLICY.md").write_bytes(raw)
    side = root / "docs" / f"HONESTY_POLICY_v{ver}.sha256"
    side.parent.mkdir(parents=True, exist_ok=True)
    side.write_text(f"{sha}  HONESTY_POLICY.md\n", encoding="utf-8")
    pp = root / "credible_deals_infra" / "policy.py"
    if pp.exists():
        t = pp.read_text(encoding="utf-8")
        t = re.sub(r'DEFAULT_POLICY_VERSION = "[^"]*"', f'DEFAULT_POLICY_VERSION = "{ver}"', t, count=1)
        t = re.sub(r'DEFAULT_HONESTY_POLICY(?:_V2)? = """[\s\S]*?"""',
                   'DEFAULT_HONESTY_POLICY = """' + text + '"""', t, count=1)
        pp.write_text(t, encoding="utf-8")
    ivp = root / "infra_version.json"
    if ivp.exists():
        iv = json.loads(ivp.read_text(encoding="utf-8"))
        iv["policy_version"] = ver; iv["policy_sha256"] = sha
        ivp.write_text(json.dumps(iv, indent=2) + "\n", encoding="utf-8")
    lp = root / "llms.txt"
    if lp.exists():
        t = lp.read_text(encoding="utf-8")
        t = re.sub(r"- Honesty Policy: HONESTY_POLICY\.md \(v[0-9.]+, sha256=[0-9a-f]+\)",
                   f"- Honesty Policy: HONESTY_POLICY.md (v{ver}, sha256={sha})", t)
        lp.write_text(t, encoding="utf-8")
    sp = root / "site" / "index.html"
    if sp.exists():
        t = sp.read_text(encoding="utf-8")
        t = re.sub(r"\(<code>v[0-9.]+</code>, sha256 <code>[0-9a-f]+</code>\)",
                   f"(<code>v{ver}</code>, sha256 <code>{sha}</code>)", t)
        sp.write_text(t, encoding="utf-8")
    print(json.dumps({"policy_version": ver, "policy_sha256": sha, "repo": str(root)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
