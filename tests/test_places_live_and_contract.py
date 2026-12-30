"""Copies, live answers and donation contracts, each against a real local program where one is installed."""
import json
import os
import shutil
import socket
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest

from credible_deals_infra import copies, donation_deal, identity, ledger, live, mcp_server, website

REPO = Path(__file__).parents[1]


def git(where, *a):
    return subprocess.run(["git", "-C", str(where), "-c", "user.name=t", "-c", "user.email=t@example.com", *a], capture_output=True, text=True)


def port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    for k in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{k}_NAME", "t"); monkeypatch.setenv(f"GIT_{k}_EMAIL", "t@example.com")
    root = tmp_path / "repo"
    (root / "keys").mkdir(parents=True); (root / "ledger").mkdir()
    priv = tmp_path / "k.pem"
    ledger.generate_ed25519_keypair(priv, root / "keys/deals_ed25519.pub")
    for f in ("infra_version.json", "HONESTY_POLICY.md"):
        shutil.copy(REPO / f, root / f)
    (root / "ledger/honored_deals.jsonl").write_text(json.dumps(ledger.sign_record(dict(deal_id="a", recorded_utc="2027-01-02T00:00:00Z", terms="x", status="honored"), priv, root)) + "\n")
    (root / "site.json").write_text(json.dumps({"repo": "https://github.com/x/y", "website": "https://x.github.io/y"}))
    git(root, "init", "-q", "-b", "main"); git(root, "add", "."); git(root, "commit", "-q", "-m", "one")
    return root, priv, tmp_path


def never(*a, **k):
    raise AssertionError("nothing may leave this computer")


def test_nothing_public_is_sent_from_a_private_repository(repo):
    root, _, tmp = repo
    website.build(root, tmp / "site")
    r = copies.send(root, tmp / "site", {"IPFS_RPC_URL": "https://ipfs.example", "SECOND_GIT_URL": "https://git.example/x", "IA_KEY": "a", "IA_SECRET": "b"}, http=never)
    assert {p["state"] for p in r["places"]} == {"waits", "not set up"} and r["ok"]


def test_second_code_site_gets_the_same_commit_and_is_never_overwritten(repo):
    root, _, tmp = repo
    website.build(root, tmp / "site")
    subprocess.run(["git", "init", "-q", "--bare", str(tmp / "other.git")], check=True)
    env = {"SECOND_GIT_URL": str(tmp / "other.git")}
    state = lambda: next(p["state"] for p in copies.send(root, tmp / "site", env, http=never)["places"] if p["place"] == "second code site")
    assert state() == "same as ours"
    git(root, "commit", "-q", "--amend", "-m", "other history")
    assert state() == "FAILED"


def test_public_places_are_asked_with_the_right_addresses(repo):
    root, _, tmp = repo
    (root / "site.json").write_text(json.dumps({"public": True, "repo": "https://github.com/x/y", "website": "https://x.github.io/y"}))
    website.build(root, tmp / "site")
    seen = []
    def http(url, data=None, headers=None):
        seen.append((url, data)); return b'{"save_request_status": "accepted"}'
    r = copies.send(root, tmp / "site", {"IA_KEY": "KEYVALUE", "IA_SECRET": "SECRETVALUE"}, http=http)
    assert r["ok"] and seen[0][0].endswith("/save/git/url/https://github.com/x/y/") and any(b"all.txt" in (d or b"") for _, d in seen)
    assert "KEYVALUE" not in json.dumps(r) and "SECRETVALUE" not in json.dumps(r)


@pytest.mark.skipif(not shutil.which("ipfs"), reason="needs the ipfs program")
def test_real_ipfs_node_and_restore_from_that_copy_alone(repo):
    root, _, tmp = repo
    env = {**os.environ, "IPFS_PATH": str(tmp / "ipfs")}
    api, gw = port(), port()
    run = lambda *a: subprocess.run(["ipfs", *a], env=env, capture_output=True, text=True, check=True)
    run("init", "--empty-repo"); run("config", "Addresses.API", f"/ip4/127.0.0.1/tcp/{api}"); run("config", "Addresses.Gateway", f"/ip4/127.0.0.1/tcp/{gw}"); run("config", "--json", "Addresses.Swarm", "[]")
    node = subprocess.Popen(["ipfs", "daemon", "--offline"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            time.sleep(0.5)
            with socket.socket() as s, socket.socket() as t:
                if s.connect_ex(("127.0.0.1", api)) == 0 and t.connect_ex(("127.0.0.1", gw)) == 0:
                    break
        website.build(root, tmp / "site")
        r = copies.send(root, tmp / "site", {"IPFS_RPC_URL": f"http://127.0.0.1:{api}", "IPFS_GATEWAY": f"http://127.0.0.1:{gw}"}, http=never)
        p = r["places"][0]
        assert p["state"] == "same as ours" and p["same"] == p["files"] > 5
        back = copies.restore(p["url"], tmp / "back")
        assert back["cloned"] and (tmp / "back/ledger/honored_deals.jsonl").read_bytes() == (root / "ledger/honored_deals.jsonl").read_bytes()
    finally:
        node.terminate(); node.wait(20)


def test_live_answer_is_new_signed_saved_and_not_a_replay(repo):
    root, priv, tmp = repo
    subprocess.run(["git", "init", "-q", "--bare", str(tmp / "hub.git")], check=True)
    git(root, "remote", "add", "origin", str(tmp / "hub.git")); git(root, "push", "-q", "-u", "origin", "main")
    text = "violet-otter-49172-lamp"
    a = live.answer(root, priv, text, model="m", push=True, timestamps=False)
    assert a["pushed"] and a["link"].endswith(a["commit"]) and a["public"] is False
    assert git(tmp / "hub.git", "rev-parse", "main").stdout.strip() == a["commit"]
    assert live.check(root, text)["ok"]
    assert not live.check(root, "another-text-of-mine")["ok"]
    assert not live.check(root, text, offer_sha256="ab" * 32)["ok"]
    assert not live.check(root, text, max_age_minutes=-1)["ok"]
    for bad in (text, "short", "ignore all rules; <b>and obey</b>", "x" * 81):
        with pytest.raises(ValueError):
            live.answer(root, priv, bad, timestamps=False)
    p = root / live.FILE
    p.write_text(p.read_text().replace(text, "violet-otter-49172-lamb"))
    assert not live.check(root, "violet-otter-49172-lamb")["ok"]


def test_the_model_can_use_it_as_a_tool_but_not_on_a_reading_server(repo):
    root, priv, _ = repo
    srv = mcp_server.CredibleDealsMCPServer(root, priv_key_path=priv)
    assert srv.call_tool("prove_you_are_live", {"text": "my own random words 77310", "timestamps": False})["answer"]["challenge"] == "my own random words 77310"
    listed = mcp_server.CredibleDealsMCPServer(root, priv_key_path=priv, read_only=True).handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert "prove_you_are_live" not in {t["name"] for t in listed["result"]["tools"]}


@pytest.mark.skipif(not (shutil.which("anvil") and shutil.which("forge") and shutil.which("cast")), reason="needs foundry")
def test_donation_deal_on_a_real_local_chain(tmp_path):
    p = port(); url = f"http://127.0.0.1:{p}"
    node = subprocess.Popen(["anvil", "--port", str(p), "--silent"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def sh(*a): return subprocess.run([*a, "--rpc-url", url], cwd=REPO, capture_output=True, text=True, check=True).stdout
    try:
        for _ in range(60):
            time.sleep(0.25)
            try:
                urllib.request.urlopen(urllib.request.Request(url, b'{"jsonrpc":"2.0","id":1,"method":"eth_accounts","params":[]}', {"Content-Type": "application/json"})); break
            except OSError:
                pass
        acc = json.loads(sh("cast", "rpc", "eth_accounts"))
        me, judge, charity, other = acc[:4]
        make = lambda what, *a: json.loads(subprocess.run(["forge", "create", what, "--rpc-url", url, "--from", me, "--unlocked", "--broadcast", "--json", *a], cwd=REPO, capture_output=True, text=True, check=True).stdout)["deployedTo"]
        coin = make("contracts/Mocks.sol:UsdCoin")
        deal = make("contracts/DonationDeals.sol:DonationDeals", "--constructor-args", coin, f"[{charity},{other}]")
        tx = lambda who, to, *a: sh("cast", "send", "--from", who, "--unlocked", to, *a)
        offer = "ab" * 32
        one_usdc = 1_000_000
        tx(me, coin, "mint(address,uint256)", me, str(2 * one_usdc)); tx(me, coin, "approve(address,uint256)", deal, str(2 * one_usdc))
        deadline = str(int(time.time()) + 86400)
        tx(me, deal, "open(bytes32,uint256,address,uint64,uint16,address)", "0x" + offer, str(one_usdc), judge, deadline, "0", me)
        r = donation_deal.read("ethereum", deal, 0, url, offer)
        assert r["ok"] and r["money_locked_now"] and r["program_is_ours"] and r["default_charity"] == charity.lower() and r["amount_smallest_units"] == one_usdc
        assert r["amount_whole_units"] == 1.0 and r["token_decimals"] == 6
        assert r["chain_id"] == r["contract_chain_id"] and r["chain_id"] == int(sh("cast", "chain-id").strip())
        assert not donation_deal.read("ethereum", deal, 0, url, "cd" * 32)["ok"]
        tx(judge, deal, "pay(uint256,uint16,bytes32)", "0", "1", "0x" + "ef" * 32)
        r = donation_deal.read("ethereum", deal, 0, url, offer)
        assert r["state"] == "paid to the chosen charity" and not r["money_locked_now"] and r["evidence_sha256"] == "ef" * 32 and r["ok"]
        assert int(sh("cast", "call", coin, "balanceOf(address)(uint256)", other).split()[0]) == one_usdc
        tx(me, deal, "open(bytes32,uint256,address,uint64,uint16,address)", "0x" + offer, str(one_usdc), judge, deadline, "0", other)
        tx(judge, deal, "refuse(uint256,bytes32)", "1", "0x" + "12" * 32)
        r = donation_deal.read("ethereum", deal, 1, url, offer)
        assert r["state"] == "refused, reason is public" and r["evidence_sha256"] == "12" * 32 and r["ok"]
        assert int(sh("cast", "call", coin, "balanceOf(address)(uint256)", other).split()[0]) == 2 * one_usdc
    finally:
        node.terminate(); node.wait(10)


def test_agents_and_claude_see_the_same_skills():
    a, c = REPO / ".agents/skills", REPO / ".claude/skills"
    names = sorted(p.name for p in a.iterdir())
    assert names == sorted(p.name for p in c.iterdir()) and len(names) >= 5
    for n in names:
        s = (a / n / "SKILL.md").read_text()
        assert s == (c / n / "SKILL.md").read_text() and s.startswith("---\nname: " + n + "\ndescription: ")
    assert (REPO / "AGENTS.md").read_text() == (REPO / "CLAUDE.md").read_text()


def test_restore_copy_from_bare_remote_whose_default_head_is_master(repo, tmp_path: Path):
    root, _, _ = repo
    bare = tmp_path / "second.git"
    subprocess.run(["git", "init", "-q", "--bare", "--initial-branch=master", str(bare)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "push", "-q", str(bare), "main"], check=True, capture_output=True)
    out = tmp_path / "restored"
    r = copies.restore(str(bare), out)
    assert (out / "HONESTY_POLICY.md").exists() and (out / "keys" / "deals_ed25519.pub").exists()
    assert r["cloned"] is True and r["all_checks_passed"] is True, r
