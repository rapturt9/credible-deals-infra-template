"""What a new folder gets by itself, and that the server only reads unless a key is named."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from credible_deals_infra import policy, verify
from credible_deals_infra.mcp_server import WRITING_TOOLS, CredibleDealsMCPServer

ROOT = Path(__file__).resolve().parents[1]


def _init(tmp_path: Path) -> Path:
    repo = tmp_path / "deals"
    subprocess.run([sys.executable, "-m", "credible_deals_infra.cli", "init", str(repo),
                    "--priv-key", str(tmp_path / "key" / "k.pem")], check=True, capture_output=True, cwd=ROOT)
    return repo


def test_init_writes_the_policy_and_pins_it(tmp_path: Path) -> None:
    repo = _init(tmp_path)
    assert (repo / "HONESTY_POLICY.md").read_bytes() == (ROOT / "HONESTY_POLICY.md").read_bytes()
    sha = policy.sha256_file(repo / "HONESTY_POLICY.md")
    ver = policy.DEFAULT_POLICY_VERSION
    assert (repo / "docs" / f"HONESTY_POLICY_v{ver}.sha256").read_text().split()[0] == sha
    last = json.loads((repo / "ledger" / "policy_changelog.jsonl").read_text().splitlines()[-1])
    assert (last["new_policy_version"], last["new_policy_sha256"]) == (ver, sha)
    assert not list(repo.rglob("*.pem"))
    assert verify.verify_repo(repo, check_git_append_only=False)["ok"] is True
    before = (repo / "ledger" / "policy_changelog.jsonl").read_text()
    policy.write_default_policy(repo)
    assert (repo / "ledger" / "policy_changelog.jsonl").read_text() == before


def test_server_without_a_key_only_reads(tmp_path: Path) -> None:
    srv = CredibleDealsMCPServer(repo_root=_init(tmp_path), read_only=True)
    names = {t["name"] for t in srv.handle_jsonrpc({"id": 1, "method": "tools/list"})["result"]["tools"]}
    assert "get_honesty_policy" in names and not names & WRITING_TOOLS
    r = srv.handle_jsonrpc({"id": 2, "method": "tools/call", "params": {"name": "commit_deal", "arguments": {}}})
    assert r["result"]["isError"] is True and "read-only" in r["result"]["content"][0]["text"]


def test_history_shows_known_departures() -> None:
    r = CredibleDealsMCPServer(repo_root=ROOT, read_only=True).call_tool("get_deal_history", {})
    assert r["known_departures_read_first"] == (ROOT / "docs" / "KNOWN_DEPARTURES.md").read_text()
