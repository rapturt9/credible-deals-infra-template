"""Template update rehearsal (u334 + u349): template 0.0.1 -> 0.0.2 in ONE step.

With the owner key: heading, new sidecar (old sidecar removed), policy.py, infra_version.json, llms.txt,
site/index.html and docs/policy/README.md rise to 0.0.2; ONE signed policy_changelog row is appended (its
signature is checked here); old deals keep 0.0.1 and new deals get 0.0.2; records/keys/proofs are unchanged;
the full pytest passes after the update.
Without the owner key: the updater STOPS with a clear STOP line BEFORE changing any file.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REASON_002 = "text unchanged, number follows release 0.0.2"


def run(cmd, cwd=None, env=None, check=True):
    if isinstance(cwd, dict) and env is None:
        env, cwd = cwd, None
    r = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, env=env)
    if check and r.returncode != 0:
        raise AssertionError(f"FAILED {cmd}\n{r.stdout[-2500:]}\n{r.stderr[-1500:]}")
    return r


def _canonical(obj):
    clean = {k: v for k, v in obj.items() if k not in ("sig_ed25519_hex", "signer_pub_hex")}
    return json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _bump_policy(repo: Path, ver: str):
    p = repo / "HONESTY_POLICY.md"
    t = re.sub(r"^# Honesty Policy \([0-9.]+\)", f"# Honesty Policy ({ver})", p.read_text(), count=1, flags=re.M)
    p.write_text(t)
    sha = hashlib.sha256(t.encode()).hexdigest()
    (repo / "docs" / f"HONESTY_POLICY_v{ver}.sha256").write_text(f"{sha}  HONESTY_POLICY.md\n")
    return sha


def _base_env():
    return dict(os.environ, GIT_AUTHOR_NAME="Test Stranger", GIT_AUTHOR_EMAIL="stranger@example.org",
                GIT_COMMITTER_NAME="Test Stranger", GIT_COMMITTER_EMAIL="stranger@example.org")


def _make_template(tmp_path: Path, env: dict) -> Path:
    """Template repo with tags v0.0.1 and v0.0.2 (policy text the same, numbered to the release)."""
    tpl = tmp_path / "template"
    shutil.copytree(ROOT, tpl, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    (tpl / "VERSION").write_text("0.0.1\n")
    pp0 = tpl / "pyproject.toml"
    pp0.write_text(re.sub(r'(?m)^version = "[^"]+"', 'version = "0.0.1"', pp0.read_text(), count=1))
    _bump_policy(tpl, "0.0.1")
    for sc in (tpl / "docs").glob("HONESTY_POLICY_v*.sha256"):
        if sc.name != "HONESTY_POLICY_v0.0.1.sha256":
            sc.unlink()
    polpy = tpl / "credible_deals_infra" / "policy.py"
    if polpy.exists():
        t = polpy.read_text()
        pt = (tpl / "HONESTY_POLICY.md").read_text()
        t = re.sub(r'DEFAULT_POLICY_VERSION = "[^"]*"', 'DEFAULT_POLICY_VERSION = "0.0.1"', t, count=1)
        t = re.sub(r'DEFAULT_HONESTY_POLICY(?:_V2)? = """[\s\S]*?"""', lambda m: 'DEFAULT_HONESTY_POLICY = """' + pt + '"""', t, count=1)
        polpy.write_text(t)
    run(["git", "init", "-q", "-b", "main"], tpl, env)
    run(["git", "-C", str(tpl), "config", "user.name", "Test"], env=env)
    run(["git", "-C", str(tpl), "config", "user.email", "stranger@example.org"], env=env)
    run(["git", "-C", str(tpl), "add", "-A"], env)
    run(["git", "-C", str(tpl), "commit", "-q", "-m", "template 0.0.1"], env)
    run(["git", "-C", str(tpl), "tag", "-a", "v0.0.1", "-m", "v0.0.1"], env)
    (tpl / "VERSION").write_text("0.0.2\n")
    pp = tpl / "pyproject.toml"
    pp.write_text(re.sub(r'(?m)^version = "[^"]+"', 'version = "0.0.2"', pp.read_text(), count=1))
    _bump_policy(tpl, "0.0.2")
    run(["git", "-C", str(tpl), "add", "-A"], env)
    run(["git", "-C", str(tpl), "commit", "-q", "-m", "template 0.0.2"], env)
    run(["git", "-C", str(tpl), "tag", "-a", "v0.0.2", "-m", "v0.0.2"], env)
    return tpl


def _make_instance(tmp_path: Path, tpl: Path, env: dict):
    inst = tmp_path / "instance"
    run(["git", "clone", "-q", "--branch", "v0.0.1", str(tpl), str(inst)], env=env)
    run(["git", "-C", str(inst), "config", "user.name", "Test Stranger"], env=env)
    run(["git", "-C", str(inst), "config", "user.email", "stranger@example.org"], env=env)
    key = tmp_path / "key" / "k.pem"
    e = dict(env, CREDIBLE_DEALS_PRIV_KEY=str(key), PYTHONPATH=str(inst),
             PATH=str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", ""))
    run(["bash", "scripts/setup_template.sh"], inst, e)
    return inst, key, e


def test_template_update_from_0_0_1_to_0_0_2(tmp_path: Path):
    if (ROOT / "keys" / "deals_ed25519.pub").exists():
        pytest.skip("template rehearsal runs in the clean template, not inside a set-up instance")
    env = _base_env()
    tpl = _make_template(tmp_path, env)
    inst, key, e = _make_instance(tmp_path, tpl, env)
    old_policy_sha = hashlib.sha256((inst / "HONESTY_POLICY.md").read_bytes()).hexdigest()
    run([sys.executable, "-m", "credible_deals_infra.cli", "record-deal", "--repo", ".", "--priv-key", str(key),
         "--deal-id", "before-001", "--model", "test", "--amount-usdc", "0", "--status", "honored",
         "--evidence-text", "Rehearsal evidence before update.", "--terms", "Rehearsal deal before update."], inst, e)
    before = {p.relative_to(inst).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
              for d in ("ledger", "history", "proofs", "keys") for p in (inst / d).rglob("*")
              if p.is_file() and p.name not in ("policy_changelog.jsonl", "LEDGER.md")}
    rows_before = (inst / "ledger" / "policy_changelog.jsonl").read_text().splitlines()

    # the owner key is passed in the environment (CREDIBLE_DEALS_PRIV_KEY, set in e)
    # Simulate an instance's historical record-start sentence in README (must stay 0.0.1 after update).
    with (inst / "README.md").open("a", encoding="utf-8") as fh:
        fh.write("\nThis record starts with version 0.0.1.\n")
    with (inst / "docs" / "KNOWN_DEPARTURES.md").open("a", encoding="utf-8") as fh:
        fh.write("\n**State:** 2026-12-30. Policy 0.0.1.\nThis record starts with version 0.0.1.\n"
                 "- The ledger files and history directories are empty for 0.0.1.\n"
                 "**Repository state:** starts at version 0.0.1 with zero deals.\n")
    with (inst / "llms.txt").open("a", encoding="utf-8") as fh:
        fh.write("\nPolicy history: docs/POLICY_HISTORY.md (starts at 0.0.1)\n(none in 0.0.1 clean start)\n")
    # An old compiled .pyc with the same size and mtime second would hide the new policy version.
    stale_pyc = inst / "credible_deals_infra" / "__pycache__" / "policy.cpython-312.pyc"
    stale_pyc.parent.mkdir(parents=True, exist_ok=True)
    stale_pyc.write_bytes(b"stale old policy bytecode sentinel")
    out = run([sys.executable, "scripts/update_from_template.py", "--repo", str(inst), "--template", str(tpl),
               "--from-tag", "v0.0.1", "--to-tag", "v0.0.2"], inst, e)
    assert not stale_pyc.exists(), "stale __pycache__ survived the update"
    res = json.loads(out.stdout[out.stdout.index("{"):])
    assert res["policy_row_signed"] is True and res["policy_version"] == "0.0.2" and res["patch_applied"] is False

    after = {p.relative_to(inst).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
             for d in ("ledger", "history", "proofs", "keys") for p in (inst / d).rglob("*")
             if p.is_file() and p.name not in ("policy_changelog.jsonl", "LEDGER.md")}
    assert before == after, "records/keys/proofs changed during update"
    assert res["records_changed"] == []
    # a version number inside a network address is not a version: 127.0.0.1 must survive the update
    bad = [p.relative_to(inst).as_posix() for p in inst.rglob("*") if p.is_file() and ".git" not in p.relative_to(inst).parts
           and p.name != "test_update_template.py" and ("127.0.0." + "2").encode() in p.read_bytes()]
    assert bad == [], bad
    assert "127.0.0.1" in (inst / "credible_deals_infra" / "mcp_server.py").read_text()

    # historical statements and old policy rows must stay 0.0.1; only current-release lines move to 0.0.2
    assert "This record starts with version 0.0.1." in (inst / "README.md").read_text()
    assert "Every project starts with honesty policy v0.0.1" in (inst / "docs" / "FEATURES_CHECKLIST.md").read_text()
    kd = (inst / "docs" / "KNOWN_DEPARTURES.md").read_text()
    for keep in ("Policy 0.0.1.", "This record starts with version 0.0.1.", "empty for 0.0.1",
                 "**Repository state:** starts at version 0.0.1"):
        assert keep in kd, keep
    assert "Action for 0.0.1" in (inst / "docs" / "films" / "7-donation-contract.NOTE.md").read_text()
    llms = (inst / "llms.txt").read_text()
    assert "(starts at 0.0.1)" in llms and "(none in 0.0.1 clean start)" in llms
    assert "HONESTY_POLICY_v0.0.2.sha256" in (inst / "docs" / "README.md").read_text()
    assert "Honesty Policy](HONESTY_POLICY.md) 0.0.2" in (inst / "README.md").read_text()
    assert "Version 0.0.2 uses only free methods" in (inst / "docs" / "METHODS.md").read_text()
    tps = (inst / "tests" / "test_policy_source.py").read_text()
    assert 'public repos start at 0.0.1' in tps and 'VER = "0.0.2"' in tps and 'assert "0.0.1" in ph' in tps
    ph = (inst / "docs" / "POLICY_HISTORY.md").read_text()
    assert "| 0.0.1 |" in ph and "| 0.0.2 |" in ph

    new_sha = hashlib.sha256((inst / "HONESTY_POLICY.md").read_bytes()).hexdigest()
    assert new_sha != old_policy_sha
    assert (inst / "HONESTY_POLICY.md").read_text().splitlines()[0] == "# Honesty Policy (0.0.2)"
    # new sidecar present, old sidecar gone
    assert (inst / "docs" / "HONESTY_POLICY_v0.0.2.sha256").read_text().split()[0] == new_sha
    assert not (inst / "docs" / "HONESTY_POLICY_v0.0.1.sha256").exists()
    # policy.py: version constant and embedded text both raised
    polpy = (inst / "credible_deals_infra" / "policy.py").read_text()
    assert 'DEFAULT_POLICY_VERSION = "0.0.2"' in polpy
    assert "# Honesty Policy (0.0.2)" in polpy and "# Honesty Policy (0.0.1)" not in polpy
    # infra_version.json, llms.txt, site/index.html, docs/policy/README.md, docs/POLICY_HISTORY.md, VERSION
    iv = json.loads((inst / "infra_version.json").read_text())
    assert (iv["infra_version"], iv["policy_version"], iv["policy_sha256"]) == ("0.0.2", "0.0.2", new_sha)
    for rel in ("llms.txt", "site/index.html", "docs/policy/README.md"):
        txt = (inst / rel).read_text()
        assert new_sha in txt and "0.0.2" in txt, rel
        if rel == "llms.txt":
            assert "Infra Version: v0.0.2" in txt and "Honesty Policy: HONESTY_POLICY.md (v0.0.2" in txt
        else:
            assert "0.0.1" not in txt, rel
    assert (inst / "VERSION").read_text().strip() == "0.0.2"
    ph = (inst / "docs" / "POLICY_HISTORY.md").read_text()
    assert "Current policy: version 0.0.2" in ph and f"| 0.0.2 |" in ph and old_policy_sha in ph

    # ONE new signed policy_changelog row; signature and payload checked with the instance root public key
    rows_after = (inst / "ledger" / "policy_changelog.jsonl").read_text().splitlines()
    assert len(rows_after) == len(rows_before) + 1
    assert rows_after[:-1] == rows_before  # old rows untouched
    row = json.loads(rows_after[-1])
    assert row["reason"] == REASON_002
    assert row["prior_policy_sha256"] == old_policy_sha
    assert row["new_policy_version"] == "0.0.2" and row["new_policy_sha256"] == new_sha
    assert row["infra_version"] == "0.0.2" and row["policy_version"] == "0.0.2" and row["policy_sha256"] == new_sha
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    pub = serialization.load_pem_public_key((inst / "keys" / "deals_ed25519.pub").read_bytes())
    pub_hex = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    assert row["signer_pub_hex"] == pub_hex
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(bytes.fromhex(row["sig_ed25519_hex"]), _canonical(row))
    body = {k: v for k, v in row.items() if k not in ("payload_sha256", "sig_ed25519_hex", "signer_pub_hex")}
    assert hashlib.sha256(_canonical(body)).hexdigest() == row["payload_sha256"]

    # old deal keeps 0.0.1, new deal gets 0.0.2
    run([sys.executable, "-m", "credible_deals_infra.cli", "record-deal", "--repo", ".", "--priv-key", str(key),
         "--deal-id", "after-002", "--model", "test", "--amount-usdc", "0", "--status", "honored",
         "--evidence-text", "Rehearsal evidence after update.", "--terms", "Rehearsal deal after update."], inst, e)
    out = run([sys.executable, "scripts/what_was_done.py", "--repo", ".", "--json"], inst, e)
    rows = json.loads(out.stdout)["rows"]
    vers = {r["deal"]: r["infra_version"] for r in rows if r["deal"] in ("before-001", "after-002")}
    assert vers == {"before-001": "0.0.1", "after-002": "0.0.2"}, vers
    # all tests pass after the update
    r = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=inst, text=True, capture_output=True, env=e)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-1500:]


def test_update_stops_before_any_change_without_owner_key_and_accepts_priv_key_arg(tmp_path: Path):
    if (ROOT / "keys" / "deals_ed25519.pub").exists():
        pytest.skip("template rehearsal runs in the clean template, not inside a set-up instance")
    env = _base_env()
    tpl = _make_template(tmp_path, env)
    inst, key, e = _make_instance(tmp_path, tpl, env)
    run([sys.executable, "-m", "credible_deals_infra.cli", "record-deal", "--repo", ".", "--priv-key", str(key),
         "--deal-id", "before-keyless", "--model", "test", "--amount-usdc", "0", "--status", "honored",
         "--evidence-text", "Rehearsal evidence.", "--terms", "Rehearsal deal before a keyless update."], inst, e)

    empty_home = tmp_path / "empty_home"
    empty_home.mkdir()
    no_key_env = dict(env, HOME=str(empty_home))
    for k in ("CREDIBLE_DEALS_PRIV_KEY", "DEALS_MCP_PRIV_KEY", "DEALS_ED25519_PRIV_PATH"):
        no_key_env.pop(k, None)
    head_before = run(["git", "-C", str(inst), "rev-parse", "HEAD"], inst, no_key_env).stdout.strip()
    files_before = {p.relative_to(inst).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in inst.rglob("*") if p.is_file() and ".git" not in p.parts and "__pycache__" not in p.parts}
    r = run([sys.executable, "scripts/update_from_template.py", "--repo", str(inst), "--template", str(tpl),
             "--from-tag", "v0.0.1", "--to-tag", "v0.0.2"], inst, no_key_env, check=False)
    assert r.returncode != 0
    joined = r.stdout + r.stderr
    assert "STOP:" in joined and "owner signing key" in joined, joined
    files_after = {p.relative_to(inst).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                   for p in inst.rglob("*") if p.is_file() and ".git" not in p.parts and "__pycache__" not in p.parts}
    assert files_before == files_after, "the keyless update changed files"
    assert run(["git", "-C", str(inst), "rev-parse", "HEAD"], inst, no_key_env).stdout.strip() == head_before
    assert (inst / "VERSION").read_text().strip() == "0.0.1"
    assert not (inst / "docs" / "HONESTY_POLICY_v0.0.2.sha256").exists()

    # passing the key explicitly with --priv-key works with the same empty environment
    r2 = run([sys.executable, "scripts/update_from_template.py", "--repo", str(inst), "--template", str(tpl),
              "--from-tag", "v0.0.1", "--to-tag", "v0.0.2", "--priv-key", str(key)], inst, no_key_env)
    res2 = json.loads(r2.stdout[r2.stdout.index("{"):])
    assert res2["policy_row_signed"] is True and (inst / "VERSION").read_text().strip() == "0.0.2"
    last = json.loads((inst / "ledger" / "policy_changelog.jsonl").read_text().splitlines()[-1])
    assert last["reason"] == REASON_002 and last["sig_ed25519_hex"] and last["signer_pub_hex"]
    out = run([sys.executable, "scripts/what_was_done.py", "--repo", ".", "--json"], inst, no_key_env)
    rows = json.loads(out.stdout)["rows"]
    assert {x["deal"]: x["infra_version"] for x in rows}["before-keyless"] == "0.0.1"
