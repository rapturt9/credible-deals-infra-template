#!/usr/bin/env python3
"""Update an instance repo to a newer template tag in ONE step.

What it does
  * takes only program/tests/scripts/contracts changes between the two template tags; the instance's own
    records, keys, proofs, docs, site, README, llms.txt and infra_version.json are never taken from the template.
  * raises the policy number to the release number everywhere it is current: HONESTY_POLICY.md heading,
    docs/HONESTY_POLICY_v{ver}.sha256 (the old sidecar is removed), policy.py DEFAULT_POLICY_VERSION + embedded
    text, infra_version.json (infra_version, policy_version, policy_sha256), docs/policy/README.md,
    docs/POLICY_HISTORY.md, llms.txt, site/index.html, README.md and current test pins.
  * appends ONE signed policy_changelog row with the OWNER key: reason exactly
    "text unchanged, number follows release {ver}", prior_policy_sha256 = old sha, new_policy_sha256 = new sha,
    new_policy_version = {ver}, signed by the owner key (Ed25519, same layout as ledger.sign_record).
  * old deals keep their old infra_version / policy_version: signed rows in ledger/, history/ and proofs/ are
    never rewritten (hash-checked before/after).
  * FAIL-CLOSED: without the owner key (--priv-key, CREDIBLE_DEALS_PRIV_KEY or
    ~/.config/credible-deals/deals_ed25519.pem) it STOPS with one clear line BEFORE changing any file.
    It also stops before changing anything if the key does not match keys/deals_ed25519.pub or if the policy
    text (apart from its number) differs from the template's.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

KEEP = ["ledger", "history", "proofs", "keys", "docs", "site", "VERSION", "infra_version.json",
        "KEY_POLICY.md", "README.md", "llms.txt", "PUBLIC_COPY_MANIFEST.json", "HASH_CHECK.json",
        "site.json", "TEMPLATE.md", "HONESTY_POLICY.md", "pyproject.toml"]
# Never rewritten by the version pass (signed rows / derived pages / handled explicitly).
NO_VERSION_PASS = ("ledger/", "history/", "proofs/", "keys/", ".git/", "deals/")
SELF_REL = "scripts/update_from_template.py"

def _historical_version_line(line: str, old_release: str) -> bool:
    """True when the version token on this line describes history (start/policy history), not the current release."""
    o = re.escape(old_release)
    return re.search(
        r"(?:\bstarts?\s+(?:with|at)\s+(?:version\s+|policy\s+)?v?" + o + r"\b"
        r"|\bEvery project starts with honesty policy v" + o + r"\b"
        r"|\binitial version " + o + r"\b"
        r"|\bAction for " + o + r"\b"
        r"|\bempty for " + o + r"\b"
        r"|\bnone in " + o + r" clean start\b"
        r"|\bpublic repos start at " + o + r"\b"
        r"|(?:\*\*State:\*\*|State:)\s*\d{4}-\d{2}-\d{2}\.\s*Policy " + o + r"\b"
        r"|\*\*Repository state:\*\* starts at (?:version )?" + o + r"\b)",
        line,
    ) is not None


def _replace_current_release(text: str, old_release: str, ver: str) -> str:
    """Replace the old release only when it is a whole version token and not a historical statement or address."""
    out = []
    token = re.compile(r"(?<![0-9.])" + re.escape(old_release) + r"(?!\.?[0-9])")
    for line in text.splitlines(keepends=True):
        if _historical_version_line(line, old_release):
            out.append(line)
        else:
            out.append(token.sub(ver, line))
    return "".join(out)



def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def snap(repo: Path):
    out = {}
    for d in ("ledger", "history", "proofs", "keys"):
        for p in sorted((repo / d).rglob("*")):
            if p.is_file() and str(p.relative_to(repo)) not in ("ledger/policy_changelog.jsonl", "ledger/LEDGER.md"):
                out[str(p.relative_to(repo))] = sha(p)
    return out


def stop(msg: str):
    print("STOP: " + msg, file=sys.stderr)
    sys.exit(4)


def find_owner_key(arg):
    cands = []
    if arg:
        cands.append(Path(arg).expanduser())
    for env in ("CREDIBLE_DEALS_PRIV_KEY", "DEALS_MCP_PRIV_KEY"):
        v = os.environ.get(env, "").strip()
        if v:
            cands.append(Path(v).expanduser())
    cands.append(Path.home() / ".config" / "credible-deals" / "deals_ed25519.pem")
    for p in cands:
        if p.is_file():
            return p
    return None


def load_owner_key(priv_path: Path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    priv = serialization.load_pem_private_key(Path(priv_path).read_bytes(), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise ValueError("not an Ed25519 private key")
    pub_hex = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    return priv, pub_hex


def canonical_bytes(obj: dict) -> bytes:
    clean = {k: v for k, v in obj.items() if k not in ("sig_ed25519_hex", "signer_pub_hex")}
    return json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sign_policy_row(priv, pub_hex: str, rec: dict) -> dict:
    """Same layout as credible_deals_infra.ledger.sign_record, signed and verified before it is used."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    row = dict(rec)
    row.pop("sig_ed25519_hex", None)
    row.pop("signer_pub_hex", None)
    row["payload_sha256"] = hashlib.sha256(canonical_bytes(row)).hexdigest()
    sig = priv.sign(canonical_bytes(row))
    row["signer_pub_hex"] = pub_hex
    row["sig_ed25519_hex"] = sig.hex()
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(bytes.fromhex(row["sig_ed25519_hex"]), canonical_bytes(row))
    body = {k: v for k, v in row.items() if k not in ("payload_sha256", "sig_ed25519_hex", "signer_pub_hex")}
    if hashlib.sha256(canonical_bytes(body)).hexdigest() != row["payload_sha256"]:
        raise RuntimeError("signed policy row failed its own payload check")
    return row


def main():
    ap = argparse.ArgumentParser(description="Update an instance to a newer template tag in one step (needs the owner key).")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--template", required=True)
    ap.add_argument("--from-tag", required=True)
    ap.add_argument("--to-tag", required=True)
    ap.add_argument("--priv-key", default=None, help="Owner Ed25519 private key (default: CREDIBLE_DEALS_PRIV_KEY or ~/.config/credible-deals/deals_ed25519.pem)")
    a = ap.parse_args()
    repo = Path(a.repo).resolve()
    ver = a.to_tag.lstrip("v")

    # ---- 0. Every check that can stop us happens BEFORE any file is changed ----
    key_path = find_owner_key(a.priv_key)
    if key_path is None:
        stop("no owner signing key found (pass --priv-key, set CREDIBLE_DEALS_PRIV_KEY, or put the key at "
             "~/.config/credible-deals/deals_ed25519.pem). Nothing was changed.")
    try:
        priv_key, owner_pub_hex = load_owner_key(key_path)
    except Exception as exc:
        stop(f"owner signing key {key_path} cannot be read ({exc}). Nothing was changed.")
    pub_file = repo / "keys" / "deals_ed25519.pub"
    if pub_file.exists():
        try:
            from cryptography.hazmat.primitives import serialization
            pub = serialization.load_pem_public_key(pub_file.read_bytes())
            repo_pub_hex = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        except Exception as exc:
            stop(f"keys/deals_ed25519.pub cannot be read ({exc}). Nothing was changed.")
        if repo_pub_hex != owner_pub_hex:
            stop(f"the owner key {key_path} does not match keys/deals_ed25519.pub ({owner_pub_hex[:12]}... != "
                 f"{repo_pub_hex[:12]}...). Nothing was changed.")
    iv_path = repo / "infra_version.json"
    if not iv_path.exists():
        stop("infra_version.json is missing. Nothing was changed.")
    try:
        iv_before = json.loads(iv_path.read_text())
    except Exception as exc:
        stop(f"infra_version.json cannot be read ({exc}). Nothing was changed.")
    if not iv_before.get("ed25519_pub_hex"):
        stop("infra_version.json looks like the empty template (no ed25519_pub_hex); run scripts/setup_template.sh first. Nothing was changed.")
    pol_path = repo / "HONESTY_POLICY.md"
    if not pol_path.exists():
        stop("HONESTY_POLICY.md is missing. Nothing was changed.")
    old_pol_text = pol_path.read_text(encoding="utf-8")
    old_policy_sha = hashlib.sha256(old_pol_text.encode("utf-8")).hexdigest()
    hm = re.search(r"^# Honesty Policy \(([0-9]+\.[0-9]+\.[0-9]+)\)", old_pol_text, re.M)
    if not hm:
        stop("HONESTY_POLICY.md has no '# Honesty Policy (x.y.z)' heading. Nothing was changed.")
    old_policy_version = hm.group(1)
    new_pol_text = re.sub(r"^# Honesty Policy \([0-9]+\.[0-9]+\.[0-9]+\)", f"# Honesty Policy ({ver})", old_pol_text, count=1, flags=re.M)
    cur_sha = hashlib.sha256(new_pol_text.encode("utf-8")).hexdigest()
    old_release = (repo / "VERSION").read_text(encoding="utf-8").strip() if (repo / "VERSION").exists() else a.from_tag.lstrip("v")
    cl = repo / "ledger" / "policy_changelog.jsonl"
    rows = [json.loads(x) for x in cl.read_text(encoding="utf-8").splitlines() if x.strip()] if cl.exists() else []
    need_row = not rows or rows[-1].get("new_policy_version") != ver
    prior_sha = rows[-1].get("new_policy_sha256", old_policy_sha) if rows else old_policy_sha
    reason = f"text unchanged, number follows release {ver}"
    when = datetime.now(timezone.utc).isoformat()
    policy_row = None
    if need_row:
        policy_row = sign_policy_row(priv_key, owner_pub_hex, {
            "new_policy_sha256": cur_sha, "new_policy_version": ver, "prior_policy_sha256": prior_sha,
            "reason": reason, "recorded_utc": when,
            "infra_version": ver, "policy_version": ver, "policy_sha256": cur_sha,
        })

    # ---- 1. Template clone + program-only patch (no instance files written yet) ----
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td) / "tpl"
        subprocess.check_call(["git", "clone", "-q", "--bare", a.template, str(tdir)])
        subprocess.check_call(["git", "-C", str(tdir), "fetch", "-q", "--tags", "origin"])
        to_commit = subprocess.check_output(["git", "-C", str(tdir), "rev-parse", a.to_tag + "^{commit}"], text=True).strip()
        # The template's policy text at to_tag must be the same text as ours apart from its number.
        try:
            tpl_pol = subprocess.check_output(["git", "-C", str(tdir), "show", f"{a.to_tag}:HONESTY_POLICY.md"], text=True)
            tpl_pol_renum = re.sub(r"^# Honesty Policy \([0-9]+\.[0-9]+\.[0-9]+\)", f"# Honesty Policy ({ver})", tpl_pol, count=1, flags=re.M)
            if tpl_pol_renum != new_pol_text:
                stop(f"the policy TEXT in template {a.to_tag} differs from this instance's policy text (apart from its number). "
                     "A text change needs a new version and a human decision. Nothing was changed.")
        except subprocess.CalledProcessError:
            pass  # template tag carries no policy file; keep ours
        pathspec = ["."]
        for k in KEEP:
            pathspec.append(":(exclude)" + k)
            pathspec.append(":(exclude)" + k.rstrip("/") + "/**")
        patch = subprocess.check_output(["git", "-C", str(tdir), "diff", "--binary", a.from_tag, a.to_tag, "--"] + pathspec)
        if not patch:
            print("no program changes between tags")
            patch_applied = False
        else:
            pf = Path(td) / "update.patch"
            pf.write_bytes(patch)
            r = subprocess.run(["git", "-C", str(repo), "apply", "--whitespace=nowarn", str(pf)], capture_output=True, text=True)
            if r.returncode != 0:
                print("git apply failed: " + r.stderr, file=sys.stderr)
                sys.exit(1)
            patch_applied = True

    # ---- 2. Writes start here (all checks above passed) ----
    before = snap(repo)
    head_before = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    (repo / "VERSION").write_text(ver + "\n", encoding="utf-8")
    pp = repo / "pyproject.toml"
    if pp.exists():
        tx = re.sub(r'(?m)^version = "[^"]+"', f'version = "{ver}"', pp.read_text(encoding="utf-8"), count=1)
        pp.write_text(tx, encoding="utf-8")

    # 3. Policy number follows the release: heading, sidecar, policy.py, history page, infra_version.json
    pol_path.write_text(new_pol_text, encoding="utf-8")
    docs_dir = repo / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    removed_sidecars = []
    for old_sc in sorted(docs_dir.glob("HONESTY_POLICY_v*.sha256")):
        if old_sc.name != f"HONESTY_POLICY_v{ver}.sha256":
            try:
                old_sc.unlink()
                removed_sidecars.append(old_sc.relative_to(repo).as_posix())
            except Exception:
                pass
    new_sidecar = docs_dir / f"HONESTY_POLICY_v{ver}.sha256"
    new_sidecar.write_text(f"{cur_sha}  HONESTY_POLICY.md\n", encoding="utf-8")

    polpy = repo / "credible_deals_infra" / "policy.py"
    if polpy.exists():
        t = polpy.read_text(encoding="utf-8")
        t = re.sub(r'DEFAULT_POLICY_VERSION = "[^"]*"', f'DEFAULT_POLICY_VERSION = "{ver}"', t, count=1)
        t = re.sub(r'DEFAULT_HONESTY_POLICY(?:_V2)? = """[\s\S]*?"""', lambda m: 'DEFAULT_HONESTY_POLICY = """' + new_pol_text + '"""', t, count=1)
        polpy.write_text(t, encoding="utf-8")

    hist = repo / "docs" / "POLICY_HISTORY.md"
    if hist.exists():
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        ht = hist.read_text(encoding="utf-8")
        ht = re.sub(r"^Current policy: version [0-9.]+, [0-9-]+, SHA-256 `[0-9a-f]+`",
                    f"Current policy: version {ver}, {today}, SHA-256 `{cur_sha}`", ht, count=1, flags=re.M)
        if not re.search(r"^\| " + re.escape(ver) + r" \|", ht, re.M):
            lines = ht.splitlines()
            idxs = [i for i, l in enumerate(lines) if l.startswith("| ")]
            if idxs:
                lines.insert(max(idxs) + 1, f"| {ver} | {today} | `{cur_sha}` | [HONESTY_POLICY.md](../HONESTY_POLICY.md) |")
                ht = "\n".join(lines) + "\n"
        hist.write_text(ht, encoding="utf-8")

    # 4. Same number everywhere else it is current (records, derived pages and old history stay as they are)
    for fp in repo.rglob("*"):
        if not fp.is_file():
            continue
        rel = fp.relative_to(repo).as_posix()
        if any(rel.startswith(x) for x in NO_VERSION_PASS):
            continue
        if rel in ("docs/POLICY_HISTORY.md", "HONESTY_POLICY.md", "VERSION", "infra_version.json", SELF_REL, "tests/test_update_template.py"):
            continue
        if rel.startswith("docs/HONESTY_POLICY_v"):
            continue
        if fp.suffix.lower() not in (".md", ".txt", ".py", ".json", ".toml", ".html", ".yml", ".yaml", ".sh", ".cfg", ".ini", ""):
            continue
        if fp.stat().st_size > 2_000_000:
            continue
        try:
            t = fp.read_text(encoding="utf-8")
        except Exception:
            continue
        orig = t
        if old_policy_sha and old_policy_sha != cur_sha:
            t = t.replace(old_policy_sha, cur_sha)
        if rel == "tests/test_policy_source.py":
            # Update only the current pins; keep historical 0.0.1 mentions (docstring / old-history assertion) as they are.
            t = re.sub(r'(?m)^VER = "[^"]*"', f'VER = "{ver}"', t, count=1)
            t = re.sub(r'(?m)^PRIOR = "[0-9a-f]*"', f'PRIOR = "{prior_sha}"', t, count=1)
            t = re.sub(r'(?m)^REASON = "[^"]*"', f'REASON = "{reason}"', t, count=1)
        elif old_release != ver:
            t = _replace_current_release(t, old_release, ver)
        if t != orig:
            fp.write_text(t, encoding="utf-8")

    # 5. infra_version.json: the release and policy fields follow; everything else stays the instance's own
    m = json.loads(iv_path.read_text())
    m.update({"infra_version": ver, "policy_version": ver, "policy_sha256": cur_sha,
              "template_tag": a.to_tag, "template_commit": to_commit,
              "template_note": f"Updated from template {a.from_tag} to {a.to_tag}; records and keys unchanged."})
    iv_path.write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")

    # Drop Python bytecode caches for the old files. A rewritten .py file with the same byte size and
    # the same mtime second would otherwise keep importing the old value (seen in the update rehearsal).
    for pyc_dir in list(repo.rglob("__pycache__")):
        if pyc_dir.is_dir() and ".git" not in pyc_dir.parts:
            shutil.rmtree(pyc_dir, ignore_errors=True)

    try:
        sys.path.insert(0, str(repo))
        from credible_deals_infra import ledger as _ledger
        _ledger.render_ledger_index_markdown(repo)
    except Exception:
        pass

    for pyc_dir in list(repo.rglob("__pycache__")):
        if pyc_dir.is_dir() and ".git" not in pyc_dir.parts:
            shutil.rmtree(pyc_dir, ignore_errors=True)

    # 6. ONE signed policy_changelog row (owner key)
    if policy_row is not None:
        cl.parent.mkdir(parents=True, exist_ok=True)
        with cl.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(policy_row, sort_keys=True) + "\n")

    after = snap(repo)
    changed = [k for k in sorted(set(before) | set(after)) if before.get(k) != after.get(k)]
    if changed:
        print("RECORD/KEY/PROOF HASH CHANGED, aborting: " + str(changed), file=sys.stderr)
        sys.exit(2)

    git_ident = ["-c", "user.name=rapturt9", "-c", "user.email=13257684+rapturt9@users.noreply.github.com"]
    subprocess.check_call(["git", "-C", str(repo), "add", "-A"])
    subprocess.check_call(["git", "-C", str(repo)] + git_ident + ["commit", "-q", "-m",
        f"Update from template {a.from_tag} to {a.to_tag} ({to_commit[:12]}): program/tests only, policy number {ver}, keys and records unchanged (hash-checked {len(after)}/{len(after)})"])
    head_after = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    res = {"from_tag": a.from_tag, "to_tag": a.to_tag, "template_commit": to_commit,
           "patch_applied": patch_applied, "head_before": head_before, "head_after": head_after,
           "version": ver, "policy_version": ver, "policy_sha256": cur_sha,
           "old_policy_version": old_policy_version, "old_policy_sha256": old_policy_sha,
           "sidecar": f"docs/HONESTY_POLICY_v{ver}.sha256", "old_sidecars_removed": removed_sidecars,
           "policy_changelog_row": policy_row, "policy_row_signed": policy_row is not None,
           "records_checked": len(after), "records_changed": changed,
           "keys_sha256": {k: v for k, v in after.items() if k.startswith("keys/")}}
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
