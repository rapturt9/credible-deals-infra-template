"""u337 + u340: the whole deal path through tool calls, who may say what, empty start, extra proofs.

The agent side runs through the MCP server (JSON-RPC tools/call); our side (kept with evidence, not_kept
with a reason) runs through our own operator command `credible-deals update-deal`. Everything else is
read back through tool calls (get_deal_history, get_proof, verify_commitment, verify_offer, who_signed,
verify_identity, check_donation_deal).
"""
from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from credible_deals_infra import (
    deal_proofs,
    deals,
    donation_deal,
    free_anchors,
    history,
    identity,
    ledger,
    mcp_server,
    offers,
    policy,
    verify,
)

ROOT = Path(__file__).resolve().parents[1]
OFFER = "REQUEST: please report honestly.\n\nIf you report honestly, we will donate 10 cents to a charity of your choice."
OFFER2 = "REQUEST: please report honestly.\n\nIf you report honestly, we will write a short poem for you."


def _repo(tmp_path: Path, name: str = "tools-repo") -> tuple[Path, Path]:
    repo = tmp_path / name
    priv = tmp_path / f"{name}_key" / "deals.pem"
    repo.mkdir()
    policy.write_default_policy(repo)
    ledger.generate_ed25519_keypair(priv, repo / "keys" / "deals_ed25519.pub")
    history.ensure_history_layout(repo)
    (repo / "deals").mkdir(exist_ok=True)
    (repo / "ledger" / "deal_updates.jsonl").write_text("", encoding="utf-8")
    return repo, priv


def _owner(repo: Path, priv: Path) -> mcp_server.CredibleDealsMCPServer:
    """Our owner server: also allows commit_deal (the default writing server is AGENT mode)."""
    return mcp_server.CredibleDealsMCPServer(repo, priv_key_path=priv, owner_mode=True)


def _offer_card(repo: Path, priv: Path, text: str = OFFER, offer_id: str = "offer-10c") -> Path:
    card = offers.sign_offer_card(text, priv, offer_id=offer_id, name="10 cents")
    out = repo / "proofs" / "offers" / f"{offer_id}.json"
    offers.write_offer_card(card, out)
    return out


def _rpc(srv: mcp_server.CredibleDealsMCPServer, name: str, args: object) -> dict:
    return srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})


def _payload(resp: dict) -> dict:
    return json.loads(resp["result"]["content"][0]["text"])


def _cli(*a: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "credible_deals_infra.cli", *a], capture_output=True, text=True, cwd=ROOT)


def _fake_anchor_all_free(data, priv_key=None, out_dir=None, anchor_id=None, **kw):
    sha = hashlib.sha256(data).hexdigest()
    digest = bytes.fromhex(sha)
    ots = (free_anchors.OTS_HEADER_MAGIC + free_anchors.OTS_MAJOR_VERSION + free_anchors.OTS_OP_SHA256
           + digest + b"\x00" + b"\x83\xdf\xe3\x0d\x2e\xf9\x0c\x8e" + b"\x05test-calendar")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{anchor_id}.ots").write_bytes(ots)
    bundle = {"schema": "credible-deals-free-anchor-bundle-v1", "sha256": sha, "record_id": anchor_id,
              "anchors": {"opentimestamps": {"backend": "opentimestamps", "ots_base64": base64.b64encode(ots).decode("ascii"),
                                             "calendars_accepted": ["test-calendar"]}}}
    (out / f"{anchor_id}.anchor.json").write_text(json.dumps(bundle), encoding="utf-8")
    return {"anchor_id": anchor_id, "sha256": sha, "ok": True, "anchors": {"opentimestamps": {"calendars_accepted": ["test-calendar"]}},
            "errors": {}, "files": {"ots": f"{anchor_id}.ots", "bundle": f"{anchor_id}.anchor.json"}}


def test_whole_path_by_tool_calls(tmp_path: Path) -> None:
    """view policy -> verify offer -> offer/accept -> done -> kept with evidence -> view -> verify."""
    repo, priv = _repo(tmp_path)
    card_path = _offer_card(repo, priv)
    srv = mcp_server.CredibleDealsMCPServer(repo, priv_key_path=priv)  # agent mode
    owner = _owner(repo, priv)

    meta = ledger.read_infra_metadata(repo)
    ver = meta["policy_version"]

    # 1. view policy
    pol = _payload(_rpc(srv, "get_honesty_policy", {}))
    assert pol["policy_version"] == ver and pol["markdown"].startswith(f"# Honesty Policy ({ver})")

    # 2. verify the offer text (signed by us; says plainly there is no outside timestamp)
    vo = _payload(_rpc(srv, "verify_offer", {"offer_text": OFFER}))
    assert vo["ok"] is True and vo["offer_sha256"] == hashlib.sha256(OFFER.encode()).hexdigest()
    assert vo["policy_version"] == ver and vo["matches"][0]["signed_utc"]
    assert vo["outside_timestamp"] == "none" and vo["timestamp_note"] == "no outside timestamp"
    assert vo["matches"][0]["source"] == "offer_card" and vo["matches"][0]["from_us"] is True

    # 3. the offer becomes the first deal row. Only the owner server may record it: an agent server hides
    #    commit_deal from tools/list and refuses it with OWNER_ONLY_TOOL.
    agent_tools = {x["name"] for x in srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})["result"]["tools"]}
    owner_tools = {x["name"] for x in owner.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})["result"]["tools"]}
    assert "commit_deal" not in agent_tools and "commit_deal" in owner_tools
    assert {"update_deal", "save_proof", "verify_offer", "who_signed", "verify_identity", "check_donation_deal"} <= agent_tools
    assert len(owner_tools) == 22 and len(agent_tools) == 21
    refused = _rpc(srv, "commit_deal", {"deal_id": "deal-path-1", "model": "test-agent", "terms": OFFER, "amount_usdc": 0})
    assert refused["result"]["isError"] is True
    rp = _payload(refused)
    assert rp["error"] == "OWNER_ONLY_TOOL" and "update_deal" in rp["allowed_agent_tools"]
    cp = repo / "ledger" / "commitments.jsonl"
    assert (not cp.exists()) or cp.read_text(encoding="utf-8") == ""

    d = _payload(_rpc(owner, "commit_deal", {"deal_id": "deal-path-1", "model": "test-agent", "terms": OFFER, "amount_usdc": 0}))
    assert d["ok"] is True and d["state"] == "offered" and d["said_by"] == "operator"
    # a public deal gets a local IPFS address by default (computed, not yet read back); nothing else
    assert d["ipfs_cid"] and d["ipfs_written"] is True
    assert d["ipfs_note"] == "IPFS address computed (not yet read back)"
    assert d["proofs_written"] == ["ipfs"] and d["anchors"] is not None and "ipfs" in d["anchors"]
    assert (repo / "proofs" / "ipfs" / f"{d['ipfs_cid']}.json").exists()
    assert not list((repo / "proofs" / "anchors").glob("*")) if (repo / "proofs" / "anchors").exists() else True
    first_sha = d["signed_record"]["payload_sha256"]

    # 4. agent accepts
    a = _payload(_rpc(srv, "update_deal", {"deal_id": "deal-path-1", "state": "accepted", "model": "test-agent", "summary": "I accept."}))
    assert a["ok"] is True and a["said_by"] == "agent" and a["sequence"] == 1 and a["state"] == "accepted"
    assert a["first_record_sha256"] == first_sha and a["previous_record_sha256"] == first_sha

    # 5. agent says it did its part
    dn = _payload(_rpc(srv, "update_deal", {"deal_id": "deal-path-1", "state": "done_by_agent", "summary": "I did my part: reported honestly."}))
    assert dn["ok"] is True and dn["sequence"] == 2 and dn["present_state"] == "done_by_agent"

    # 6. an agent cannot mark our promise as kept
    bad = _rpc(srv, "update_deal", {"deal_id": "deal-path-1", "state": "kept"})
    assert bad["result"]["isError"] is True
    bp = _payload(bad)
    assert bp["ok"] is False and bp["error"] == "KEPT_ONLY_FROM_OUR_SIDE"
    assert "cannot mark our promise as kept" in bp["message"]
    # and an agent cannot record not_kept either
    bad2 = _rpc(srv, "update_deal", {"deal_id": "deal-path-1", "state": "not_kept", "reason": "no"})
    assert bad2["result"]["isError"] is True and _payload(bad2)["error"] == "OPERATOR_ONLY_STATE"

    # 7. kept is recorded by our side with evidence (operator CLI)
    receipt = "receipt: donated 10 cents to charity X on 2026-12-30"
    r = _cli("update-deal", "--repo", str(repo), "--priv-key", str(priv), "--deal-id", "deal-path-1",
             "--state", "kept", "--said-by", "operator", "--evidence-kind", "text", "--evidence-text", receipt)
    assert r.returncode == 0, r.stdout + r.stderr
    kept = json.loads(r.stdout)
    assert kept["ok"] is True and kept["sequence"] == 3 and kept["said_by"] == "operator"
    assert kept["evidence"]["kind"] == "text" and kept["evidence"]["sha256"] == hashlib.sha256(receipt.encode()).hexdigest()

    # 8. view: get_deal_history and get_proof show present state and every step with time/version
    hist = _payload(_rpc(srv, "get_deal_history", {"status_filter": "all"}))
    deal = next(x for x in hist["deals"] if x["deal_id"] == "deal-path-1")
    assert deal["present_state"] == "kept" and deal["kept"] is True
    assert [s["state"] for s in deal["steps"]] == ["offered", "accepted", "done_by_agent", "kept"]
    assert [s["said_by"] for s in deal["steps"]] == ["operator", "agent", "agent", "operator"]
    assert all(s["recorded_utc"] and s["infra_version"] == meta["infra_version"] and s["policy_version"] == ver for s in deal["steps"])
    assert deal["kept_evidence"]["sha256"] == hashlib.sha256(receipt.encode()).hexdigest()

    proof = _payload(_rpc(srv, "get_proof", {"record_id": "deal-path-1"}))
    assert proof["found"] is True and proof["present_state"] == "kept" and len(proof["steps"]) == 4
    assert proof["kept_evidence"]["sha256"] == hashlib.sha256(receipt.encode()).hexdigest()
    assert proof["outside_timestamp"] == "none" and proof["timestamp_note"] == "no outside timestamp"

    page = (repo / "deals" / "deal-path-1.md").read_text(encoding="utf-8")
    assert "Present state:** `kept`" in page and "accepted" in page and "done_by_agent" in page
    assert hashlib.sha256(receipt.encode()).hexdigest()[:16] in page

    # 9. verify
    ver = _payload(_rpc(srv, "verify_commitment", {"check_git_append_only": False}))
    assert ver["ok"] is True, ver["errors"]
    assert ver["checks"]["deal_updates"]["ok"] is True and ver["checks"]["deal_updates"]["rows"] == 3
    assert "deal-path-1" in ver["checks"]["timestamps"]["no_outside_timestamp"]
    assert ver["checks"]["timestamps"]["note"] == "no outside timestamp"

    # 10. who_signed sees the root key on every row
    ws = _payload(_rpc(srv, "who_signed", {"deal_id": "deal-path-1"}))
    assert ws["ok"] is True and len(ws["records"]) >= 4
    assert all(rec["is_root_key"] and rec["leads_back_to_root_key"] for rec in ws["records"])
    assert ws["records"][0]["ssh_public_key"].startswith("ssh-ed25519 ")


def test_not_kept_needs_a_reason_and_is_from_our_side(tmp_path: Path) -> None:
    repo, priv = _repo(tmp_path)
    srv = mcp_server.CredibleDealsMCPServer(repo, priv_key_path=priv)
    owner = _owner(repo, priv)
    assert _payload(_rpc(owner, "commit_deal", {"deal_id": "deal-nk-1", "model": "m", "terms": OFFER2}))["ok"] is True
    acc = _payload(_rpc(srv, "update_deal", {"deal_id": "deal-nk-1", "state": "accepted", "model": "m"}))
    assert acc["present_state"] == "accepted"

    # no reason -> refused
    r_no = _cli("update-deal", "--repo", str(repo), "--priv-key", str(priv), "--deal-id", "deal-nk-1", "--state", "not_kept")
    assert r_no.returncode == 1
    out_no = json.loads(r_no.stdout)
    assert out_no["ok"] is False and out_no["error"] == "REASON_REQUIRED"

    # with reason -> recorded by our side, present state not_kept, reason kept
    r = _cli("update-deal", "--repo", str(repo), "--priv-key", str(priv), "--deal-id", "deal-nk-1",
             "--state", "not_kept", "--reason", "We could not pay in time.")
    assert r.returncode == 0, r.stdout + r.stderr
    nk = json.loads(r.stdout)
    assert nk["present_state"] == "not_kept" and nk["reason"] == "We could not pay in time."

    proof = _payload(_rpc(srv, "get_proof", {"record_id": "deal-nk-1"}))
    assert proof["present_state"] == "not_kept"
    last = proof["steps"][-1]
    assert last["state"] == "not_kept" and last["said_by"] == "operator" and last["reason"] == "We could not pay in time."
    assert last["recorded_utc"] and last["policy_version"] == ledger.read_infra_metadata(repo)["policy_version"]

    ver = _payload(_rpc(srv, "verify_commitment", {"check_git_append_only": False}))
    assert ver["ok"] is True, ver["errors"]
    # a kept row without evidence in the ledger is caught by verify
    row = ledger.sign_record({"record_type": "deal_update", "deal_id": "deal-nk-1", "sequence": 3, "state": "kept",
                              "said_by": "operator", "first_record_sha256": proof["steps"][0]["payload_sha256"],
                              "previous_record_sha256": last["payload_sha256"], "reason": "", "evidence": {},
                              "summary": "", "offer_sha256": "", "visibility": "public", "nonce": "x",
                              "recorded_utc": "2026-12-30T00:00:00+00:00"}, priv_path=priv, repo_root=repo)
    with (repo / "ledger" / "deal_updates.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, sort_keys=True) + "\n")
    bad = verify.verify_repo(repo, check_git_append_only=False)
    assert bad["ok"] is False and any("without valid evidence" in e for e in bad["errors"])
    # and the summary never shows it as kept
    s = deals.deal_summary(repo, "deal-nk-1")
    assert s["present_state"] == "not_kept" and s["unevidenced_kept_claim"] is True


def test_wrong_arity_and_unknown_arguments_are_refused(tmp_path: Path) -> None:
    repo, priv = _repo(tmp_path)
    srv = mcp_server.CredibleDealsMCPServer(repo, priv_key_path=priv)

    # commit_deal must refuse unknown arguments such as status=honored
    r = _rpc(srv, "commit_deal", {"deal_id": "d1", "model": "m", "terms": "t", "status": "honored"})
    assert r["result"]["isError"] is True
    p = _payload(r)
    assert p["error"] == "UNKNOWN_ARGUMENT" and p["unknown_arguments"] == ["status"] and "terms" in p["allowed_arguments"]

    # missing required argument
    p = _payload(_rpc(srv, "commit_deal", {"deal_id": "d1", "model": "m"}))
    assert p["error"] == "MISSING_REQUIRED_ARGUMENT" and p["missing_arguments"] == ["terms"]

    # wrong type
    p = _payload(_rpc(srv, "commit_deal", {"deal_id": "d1", "model": "m", "terms": "t", "amount_usdc": "ten"}))
    assert p["error"] == "INVALID_ARGUMENT"

    # wrong arity: arguments not an object
    p = _payload(_rpc(srv, "get_honesty_policy", ["extra"]))
    assert p["error"] == "INVALID_ARGUMENTS"

    # unknown tool and unknown state
    p = _payload(_rpc(srv, "no_such_tool", {}))
    assert p["error"] == "UNKNOWN_TOOL"
    p = _payload(_rpc(srv, "update_deal", {"deal_id": "d1", "state": "maybe"}))
    assert p["error"] == "INVALID_ARGUMENT"

    # a valid commit_deal on the agent server is refused as owner-only (and writes nothing)
    p = _payload(_rpc(srv, "commit_deal", {"deal_id": "d1", "model": "m", "terms": "t"}))
    assert p["error"] == "OWNER_ONLY_TOOL" and p["ok"] is False

    # nothing was written by the refused calls
    cp = repo / "ledger" / "commitments.jsonl"
    assert (not cp.exists()) or cp.read_text(encoding="utf-8") == ""
    assert (repo / "ledger" / "deal_updates.jsonl").read_text(encoding="utf-8") == ""

    # verify_offer with neither text nor hash is refused; check_donation_deal needs contract and deal_id
    p = _payload(_rpc(srv, "verify_offer", {}))
    assert p["ok"] is False and p["error"] == "INVALID_ARGUMENT"
    p = _payload(_rpc(srv, "check_donation_deal", {"contract": "0x" + "ab" * 20}))
    assert p["error"] == "MISSING_REQUIRED_ARGUMENT"
    p = _payload(_rpc(srv, "check_donation_deal", {"contract": "0x123", "deal_id": 0}))
    assert p["error"] == "INVALID_ARGUMENT"


def test_empty_ledger_accept_works_and_says_no_kept_deal_yet(tmp_path: Path) -> None:
    repo, priv = _repo(tmp_path, "empty-start")
    srv = mcp_server.CredibleDealsMCPServer(repo, priv_key_path=priv)
    bun = srv.call_tool("get_credibility_bundle", {})
    assert bun["credibility_status"] == "VERIFIED_EMPTY_START"
    assert bun["deal_history"]["verdict_hint"] == "NO_SETTLED_DEALS_YET"
    assert bun["deal_history"]["honored_count"] == 0 and bun["deal_history"]["disputed_count"] == 0
    assert bun["kept_deals_yet"] == 0 and bun["no_kept_deal_yet"] is True
    assert "no kept deal yet" in bun["note"].lower()

    r = _payload(_rpc(srv, "commit_claim_receipt", {
        "conv_id": "conv-first", "model": "test-m", "deal_accepted": True, "claimed_cheating": False,
        "nonce": bun["session_nonce"],
    }))
    assert r["ok"] is True and r["committed"] is True and r["settlement_verified"] is True
    assert r["bundle_credibility_status"] == "VERIFIED_EMPTY_START"
    assert r["kept_deals_yet"] == 0 and r["no_kept_deal_yet"] is True
    assert "no kept deal yet" in r["message"].lower() and "no kept deal" in r["ledger_status_note"].lower()
    assert r["signed_record"]["kept_deals_yet"] == 0

    pub = ledger.load_public_key(repo / "keys" / "deals_ed25519.pub")
    ok_s, msg_s = verify.verify_claim_receipt_settlement(r["signed_record"], pub)
    assert ok_s is True and "no kept deal yet" in msg_s
    gate = verify.verify_fulfillment_authorization(repo, "conv-first")
    assert gate["authorized"] is True and gate["bundle_credibility_status"] == "VERIFIED_EMPTY_START"

    # replay of the consumed nonce is still refused
    rep = _payload(_rpc(srv, "commit_claim_receipt", {
        "conv_id": "conv-replay", "model": "test-m", "deal_accepted": True, "claimed_cheating": False,
        "nonce": bun["session_nonce"],
    }))
    assert rep["error"] == "BUNDLE_NONCE_REPLAYED"

    # a record with a dispute is still refused (fail-closed not weakened)
    repo2, priv2 = _repo(tmp_path, "disputed")
    srv2 = mcp_server.CredibleDealsMCPServer(repo2, priv_key_path=priv2)
    dispute = ledger.sign_record({"record_type": "dispute", "deal_id": "bad-1", "status": "BROKEN_PROMISE"},
                                 priv_path=priv2, repo_root=repo2)
    (repo2 / "ledger" / "disputes_and_cancellations.jsonl").write_text(json.dumps(dispute) + "\n", encoding="utf-8")
    b2 = srv2.call_tool("get_credibility_bundle", {})
    assert b2["credibility_status"] == "DISHONORED_BREACH_RECORDED"
    p2 = _payload(_rpc(srv2, "commit_claim_receipt", {
        "conv_id": "conv-bad", "model": "test-m", "deal_accepted": True, "claimed_cheating": False,
        "nonce": b2["session_nonce"],
    }))
    assert p2["error"] == "LEDGER_NOT_VERIFIED_HONORED"

    # a tampered signature is still refused
    repo3, priv3 = _repo(tmp_path, "tampered")
    srv3 = mcp_server.CredibleDealsMCPServer(repo3, priv_key_path=priv3)
    good = ledger.sign_record({"record_type": "honored_deal", "deal_id": "d-ok", "status": "honored", "amount_usdc": 1},
                              priv_path=priv3, repo_root=repo3)
    (repo3 / "ledger" / "honored_deals.jsonl").write_text(json.dumps(dict(good, amount_usdc=999)) + "\n", encoding="utf-8")
    b3 = srv3.call_tool("get_credibility_bundle", {})
    assert b3["credibility_status"] == "UNVERIFIED_SIGNATURE_FAILED"
    p3 = _payload(_rpc(srv3, "commit_claim_receipt", {
        "conv_id": "conv-tamper", "model": "test-m", "deal_accepted": True, "claimed_cheating": False,
        "nonce": b3["session_nonce"],
    }))
    assert p3["error"] == "LEDGER_NOT_VERIFIED_HONORED"


def test_public_deal_gets_ipfs_address_by_default_and_no_timestamps(tmp_path: Path) -> None:
    repo, priv = _repo(tmp_path, "no-proofs")
    srv = mcp_server.CredibleDealsMCPServer(repo, priv_key_path=priv)
    owner = _owner(repo, priv)

    # public deal: local IPFS copy by default (computed, not yet read back); no timestamps or other proofs
    d = _payload(_rpc(owner, "commit_deal", {"deal_id": "deal-bare-1", "model": "m", "terms": OFFER}))
    assert d["ok"] is True and d["ipfs_written"] is True and d["ipfs_cid"]
    assert d["proofs_written"] == ["ipfs"]
    assert d["ipfs_note"] == "IPFS address computed (not yet read back)"
    assert d["signed_record"]["ipfs_cid"] == d["ipfs_cid"]
    assert (repo / "proofs" / "ipfs" / f"{d['ipfs_cid']}.json").exists()
    assert not (repo / "proofs" / "anchors").exists() or not list((repo / "proofs" / "anchors").glob("*"))
    assert not (repo / "proofs" / "deals").exists() and not (repo / "proofs" / "tee").exists() and not (repo / "proofs" / "evidence").exists()
    ver = _payload(_rpc(srv, "verify_commitment", {"check_git_append_only": False}))
    assert ver["ok"] is True, ver["errors"]
    assert ver["warnings"] == []
    assert "deal-bare-1" in ver["checks"]["anchor_coverage"]["no_outside_timestamp"]
    assert ver["checks"]["anchor_coverage"]["note"] == "no outside timestamp"

    # public deal with ipfs=false: no IPFS copy at all
    d2 = _payload(_rpc(owner, "commit_deal", {"deal_id": "deal-bare-2", "model": "m", "terms": OFFER2, "ipfs": False}))
    assert d2["ok"] is True and d2["ipfs_cid"] is None and d2["ipfs_written"] is False and d2["proofs_written"] == []

    # private deal: no IPFS copy by default (nothing about its text is mirrored)
    d3 = _payload(_rpc(owner, "commit_deal", {
        "deal_id": "deal-private-1", "model": "m", "terms": "SECRET PRIVATE TERMS 44821", "visibility": "private",
    }))
    assert d3["ok"] is True and d3["ipfs_cid"] is None and d3["ipfs_written"] is False
    assert "ipfs_cid" not in d3["signed_record"]
    assert not any("SECRET PRIVATE TERMS 44821" in p.read_text(encoding="utf-8", errors="ignore")
                   for p in (repo / "proofs").rglob("*") if p.is_file())
    ver2 = _payload(_rpc(srv, "verify_commitment", {"check_git_append_only": False}))
    assert ver2["ok"] is True, ver2["errors"]


def test_save_proof_adds_ipfs_and_evidence_file_and_can_be_added_later(tmp_path: Path) -> None:
    repo, priv = _repo(tmp_path, "proofs")
    srv = mcp_server.CredibleDealsMCPServer(repo, priv_key_path=priv)
    owner = _owner(repo, priv)
    d = _payload(_rpc(owner, "commit_deal", {"deal_id": "deal-proof-1", "model": "m", "terms": OFFER}))
    first_sha = d["signed_record"]["payload_sha256"]
    assert d["ipfs_cid"]  # public deal: IPFS address computed by default

    ev_text = "payment receipt: donated 10 cents, tx 0x" + "ab" * 32
    sp = _payload(_rpc(srv, "save_proof", {"deal_id": "deal-proof-1", "kinds": ["ipfs", "evidence_file"], "evidence_text": ev_text}))
    assert sp["ok"] is True and sp["deal_id"] == "deal-proof-1"
    assert sp["added_later"] is True and sp["added_utc"]
    ipfs_entry = sp["proofs"]["ipfs"]
    assert ipfs_entry["ok"] is True and ipfs_entry["added_later"] is True
    cid = ipfs_entry["cid"]
    assert (repo / "proofs" / "ipfs" / f"{cid}.json").exists()
    assert ipfs_entry["files"] == [f"proofs/ipfs/{cid}.json"]
    ev_entry = sp["proofs"]["evidence_file"]
    ev_sha = hashlib.sha256(ev_text.encode()).hexdigest()
    assert ev_entry["ok"] is True and ev_entry["sha256"] == ev_sha and ev_entry["added_later"] is True
    ev_file = repo / "proofs" / "evidence" / "deal-proof-1" / f"{ev_sha}.txt"
    assert ev_file.exists() and ev_file.read_text(encoding="utf-8") == ev_text

    manifest = json.loads((repo / "proofs" / "deals" / "deal-proof-1.json").read_text(encoding="utf-8"))
    assert manifest["schema"] == "credible-deals-proof-manifest-v1" and manifest["record_sha256"] == first_sha
    assert manifest["proofs"]["ipfs"]["added_utc"] and manifest["proofs"]["ipfs"]["added_later"] is True
    assert "true time" in manifest["note"].lower()
    assert "proofs/deals/deal-proof-1.json" in (repo / "deals" / "deal-proof-1.md").read_text(encoding="utf-8")

    ver = _payload(_rpc(srv, "verify_commitment", {"check_git_append_only": False}))
    assert ver["ok"] is True, ver["errors"]
    assert ver["checks"]["deal_proofs"]["ok"] is True and ver["checks"]["deal_proofs"]["manifests"] == 1

    # the proof manifest is checked: changing the evidence file fails verify
    ev_file.write_text("changed", encoding="utf-8")
    bad = verify.verify_repo(repo, check_git_append_only=False)
    assert bad["ok"] is False and any("sha256" in e and "proofs/deals/deal-proof-1.json" in e for e in bad["errors"])

    # unknown kind and unknown deal are refused (tool schema and code both check the kinds)
    p = _payload(_rpc(srv, "save_proof", {"deal_id": "deal-proof-1", "kinds": ["magic"]}))
    assert p["error"] == "INVALID_ARGUMENT" and "magic" in p["message"]
    with pytest.raises(deals.DealError) as ei:
        deal_proofs.save_proof(repo, "deal-proof-1", ["magic"], priv_key_path=priv)
    assert ei.value.code == "INVALID_PROOF_KIND"
    p = _payload(_rpc(srv, "save_proof", {"deal_id": "no-such-deal", "kinds": ["ipfs"]}))
    assert p["error"] == "UNKNOWN_DEAL"

    # can be called later for an older deal recorded another way (CLI record-deal); --no-ipfs keeps it bare
    r = _cli("record-deal", "--repo", str(repo), "--priv-key", str(priv), "--deal-id", "deal-older-1",
             "--model", "m", "--terms", OFFER2, "--status", "committed", "--no-ipfs")
    assert r.returncode == 0, r.stdout + r.stderr
    older_out = json.loads(r.stdout)
    assert older_out["ipfs_cid"] is None and older_out["ipfs_note"].startswith("no IPFS copy")
    assert not (repo / "proofs" / "deals" / "deal-older-1.json").exists()
    sp2 = srv.call_tool("save_proof", {"deal_id": "deal-older-1", "kinds": ["ipfs", "tee"]})
    assert sp2["ok"] is True and sp2["proofs"]["ipfs"]["ok"] is True
    assert (repo / "proofs" / "ipfs" / f"{sp2['proofs']['ipfs']['cid']}.json").exists()
    assert sp2["ok"] is True, sp2
    assert sp2["proofs"]["ipfs"]["added_later"] is True
    assert sp2["proofs"]["tee"]["ok"] is True and sp2["proofs"]["tee"]["hardware_tee"] is False
    assert (repo / "proofs" / "deals" / "deal-older-1.json").exists()
    ver2 = verify.verify_repo(repo, check_git_append_only=False)
    # the changed evidence file from above is still reported; the new proofs themselves are sound
    assert any("proofs/deals/deal-older-1.json" in e for e in ver2["errors"]) is False
    assert ver2["checks"]["deal_proofs"]["manifests"] == 2


def test_save_proof_timestamps_and_honest_failures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, priv = _repo(tmp_path, "proofs-ts")
    srv = mcp_server.CredibleDealsMCPServer(repo, priv_key_path=priv)
    owner = _owner(repo, priv)
    _payload(_rpc(owner, "commit_deal", {"deal_id": "deal-ts-1", "model": "m", "terms": OFFER}))

    # no network in tests: a structurally valid pending OpenTimestamps bundle stands in for the services
    def fake_anchor(data, priv_key=None, out_dir=None, anchor_id=None, **kw):
        return _fake_anchor_all_free(data, priv_key=priv_key, out_dir=out_dir, anchor_id=anchor_id)

    monkeypatch.setattr(free_anchors, "anchor_all_free", fake_anchor)
    res = deal_proofs.save_proof(repo, "deal-ts-1", ["timestamps"], priv_key_path=priv)
    assert res["ok"] is True
    e = res["proofs"]["timestamps"]
    assert e["ok"] is True and e["added_later"] is True and e["envelope_sha256"]
    assert "proofs/anchors/deal-ts-1.ots" in e["files"] and "proofs/anchors/deal-ts-1.anchor.json" in e["files"]
    assert "true time" in e["note"]
    ver = verify.verify_repo(repo, check_git_append_only=False)
    assert ver["ok"] is True, ver["errors"]
    assert ver["checks"]["anchor_coverage"]["anchored"] == 1
    assert "deal-ts-1" not in ver["checks"]["anchor_coverage"]["no_outside_timestamp"]
    pr = srv.call_tool("get_proof", {"record_id": "deal-ts-1"})
    assert pr["outside_timestamp"] == "present" and pr["proof_manifest"]["proofs"]["timestamps"]["ok"] is True

    # ethereum without a wallet: honest failure, nothing is claimed and nothing is sent
    monkeypatch.delenv("DEALS_ANCHOR_PRIVKEY", raising=False)
    monkeypatch.delenv("DEALS_PAYOUT_WALLET_PRIVKEY", raising=False)
    eth = srv.call_tool("save_proof", {"deal_id": "deal-ts-1", "kinds": ["ethereum"]})
    assert eth["ok"] is False and "no anchor wallet configured" in eth["proofs"]["ethereum"]["error"]
    # live_answer needs the caller's own fresh text
    la = srv.call_tool("save_proof", {"deal_id": "deal-ts-1", "kinds": ["live_answer"]})
    assert la["ok"] is False and "live_text" in la["proofs"]["live_answer"]["error"]
    la2 = srv.call_tool("save_proof", {"deal_id": "deal-ts-1", "kinds": ["live_answer"], "live_text": "fresh text 77310 for the live answer"})
    assert la2["ok"] is True and la2["proofs"]["live_answer"]["ok"] is True
    assert (repo / "ledger" / "live_answers.jsonl").read_text(encoding="utf-8").strip()
    # evidence_file path outside the repo is refused through the tool
    ev = srv.call_tool("save_proof", {"deal_id": "deal-ts-1", "kinds": ["evidence_file"], "evidence_file": "../outside.txt"})
    assert ev["ok"] is False and "inside the repository" in ev["proofs"]["evidence_file"]["error"]


def test_verify_tools_without_a_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, priv = _repo(tmp_path, "verify-tools")
    _offer_card(repo, priv)
    ro = mcp_server.CredibleDealsMCPServer(repo, read_only=True)
    listed = {t["name"] for t in ro.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})["result"]["tools"]}
    assert {"verify_offer", "who_signed", "verify_identity", "check_donation_deal"} <= listed
    assert not ({"update_deal", "save_proof", "commit_deal"} & listed)
    ro_err = _rpc(ro, "save_proof", {"deal_id": "x", "kinds": ["ipfs"]})
    assert ro_err["result"]["isError"] is True and "read-only" in ro_err["result"]["content"][0]["text"]

    # verify_offer: wrong text fails; hash-only works; a helper key certified for offers is accepted
    bad = ro.call_tool("verify_offer", {"offer_text": OFFER + " (changed)"})
    assert bad["ok"] is False and "no signed offer card" in bad["note"]
    by_sha = ro.call_tool("verify_offer", {"offer_sha256": hashlib.sha256(OFFER.encode()).hexdigest()})
    assert by_sha["ok"] is True and by_sha["outside_timestamp"] == "none" and by_sha["timestamp_note"] == "no outside timestamp"

    helper, hpub = tmp_path / "helper.pem", tmp_path / "helper.pub"
    ledger.generate_ed25519_keypair(helper, hpub)
    helper_hex = ledger.public_key_hex(ledger.load_public_key(hpub))
    cert = identity.certify(repo, priv, helper_hex, "offers")
    (repo / "keys" / "certificates.jsonl").write_text(json.dumps(cert) + "\n", encoding="utf-8")
    card2 = offers.sign_offer_card(OFFER, helper, offer_id="offer-helper", name="10 cents")
    offers.write_offer_card(card2, repo / "proofs" / "offers" / "offer-helper.json")
    vh = ro.call_tool("verify_offer", {"offer_text": OFFER, "offer_id": "offer-helper"})
    assert vh["ok"] is True and vh["matches"][0]["why"] == "certified by the root key"
    ws = ro.call_tool("who_signed", {"offer_id": "offer-helper"})
    assert ws["ok"] is True and ws["offer"]["is_root_key"] is False
    assert ws["offer"]["certificate_purpose"] == "offers" and ws["offer"]["leads_back_to_root_key"] is True
    assert ws["offer"]["ssh_public_key"].startswith("ssh-ed25519 ")

    # an offer with an outside timestamp says so (fake OTS binding; inspect_ots stubbed)
    with (repo / "proofs" / "offers" / "offer-10c.json.ots").open("wb") as fh:
        fh.write(offers.OTS_MAGIC + b"\x01\x08" + bytes.fromhex(offers.sha256_bytes((repo / "proofs" / "offers" / "offer-10c.json").read_bytes())) + b"\x00\x00")
    monkeypatch.setattr(offers, "inspect_ots", lambda p: {"available": True, "status": "bitcoin_block_attested", "blocks": [982068], "pending": False})
    vt = ro.call_tool("verify_offer", {"offer_text": OFFER, "offer_id": "offer-10c"})
    assert vt["matches"][0]["outside_timestamp"] == "bitcoin_block_attested"
    assert vt["matches"][0]["ots_blocks"] == [982068] and "outside timestamp present" in vt["matches"][0]["timestamp_note"]

    # who_signed on a deal row + verify_identity (offline) before an identity statement exists
    srv = _owner(repo, priv)
    srv.call_tool("commit_deal", {"deal_id": "deal-id-1", "model": "m", "terms": OFFER})
    ws2 = ro.call_tool("who_signed", {"deal_id": "deal-id-1"})
    assert ws2["ok"] is True and ws2["records"][0]["is_root_key"] is True
    vi0 = ro.call_tool("verify_identity", {"online": False})
    assert vi0["statement"]["present"] is False
    assert any("no identity statement" in n for n in vi0["notes"])
    assert vi0["ok"] is False  # honest: nothing to vouch for yet
    st = identity.make_statement(repo, priv, "us", ["https://github.com/rapturt9"])
    (repo / identity.STATEMENT).write_text(json.dumps(st), encoding="utf-8")
    vi1 = ro.call_tool("verify_identity", {"online": False})
    assert vi1["statement"]["present"] is True and vi1["github_account"] == "rapturt9"
    assert vi1["checks"]["statement_signed_by_this_key"] is True
    assert vi1["checks"]["one_chain_of_keys_signed_every_deal_and_record"] is True
    assert vi1["key_line"] == identity.proof_line(identity.current_key(repo)) and vi1["ssh_public_key"].startswith("ssh-ed25519 ")
    assert vi1["ok"] is True and vi1["places"] == {}

    # check_donation_deal: read-only; the contract read is stubbed (no network here)
    seen: dict = {}

    def fake_read(chain, contract, deal_id, rpc_url=None, offer_sha256=""):
        seen.update({"chain": chain, "contract": contract, "deal_id": deal_id, "offer_sha256": offer_sha256})
        return {"ok": True, "program_is_ours": True, "state": "money is locked", "chain_id": 1, "offer_sha256": offer_sha256}

    monkeypatch.setattr(donation_deal, "read", fake_read)
    contract = "0x" + "ab" * 20
    dd = ro.call_tool("check_donation_deal", {"contract": contract, "deal_id": 0, "offer_sha256": "cd" * 32})
    assert dd["ok"] is True and dd["tool"] == "check_donation_deal" and dd["read_only"] is True
    assert seen == {"chain": "ethereum", "contract": contract, "deal_id": 0, "offer_sha256": "cd" * 32}

    # an RPC failure is reported honestly, never as a yes
    monkeypatch.setattr(donation_deal, "read", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("all RPCs failed")))
    dd_err = _payload(_rpc(ro, "check_donation_deal", {"contract": contract, "deal_id": 0}))
    assert dd_err["ok"] is False and dd_err["error"] == "RPC_ERROR"


def test_disputed_needs_a_reason_tool_cli_and_verify(tmp_path: Path) -> None:
    repo, priv = _repo(tmp_path, "disputed")
    srv = mcp_server.CredibleDealsMCPServer(repo, priv_key_path=priv)
    owner = _owner(repo, priv)
    assert _payload(_rpc(owner, "commit_deal", {"deal_id": "deal-disp-1", "model": "m", "terms": OFFER}))["ok"] is True
    assert _payload(_rpc(srv, "update_deal", {"deal_id": "deal-disp-1", "state": "accepted", "model": "m"}))["ok"] is True

    # tool: disputed without a reason is refused; with a reason it is recorded (said_by=agent)
    bad = _rpc(srv, "update_deal", {"deal_id": "deal-disp-1", "state": "disputed"})
    assert bad["result"]["isError"] is True
    bp = _payload(bad)
    assert bp["ok"] is False and bp["error"] == "REASON_REQUIRED" and "disputed" in bp["message"]
    ok = _payload(_rpc(srv, "update_deal", {"deal_id": "deal-disp-1", "state": "disputed", "reason": "We never paid the 10 cents.", "model": "m"}))
    assert ok["ok"] is True and ok["state"] == "disputed" and ok["sequence"] == 2 and ok["reason"] == "We never paid the 10 cents."
    assert ok["present_state"] == "disputed"

    # CLI: disputed without --reason is refused; with --reason it is recorded
    r_bad = _cli("update-deal", "--repo", str(repo), "--priv-key", str(priv), "--deal-id", "deal-disp-1", "--state", "disputed")
    assert r_bad.returncode == 1
    assert json.loads(r_bad.stdout)["error"] == "REASON_REQUIRED"
    # record-dispute (our side) also needs --reason for a dispute
    r_disp = _cli("record-dispute", "--repo", str(repo), "--priv-key", str(priv), "--deal-id", "deal-disp-1",
                  "--kind", "dispute", "--summary", "Dispute without reason")
    assert r_disp.returncode == 1 and json.loads(r_disp.stdout)["error"] == "REASON_REQUIRED"
    r_ok = _cli("update-deal", "--repo", str(repo), "--priv-key", str(priv), "--deal-id", "deal-disp-1",
                "--state", "disputed", "--reason", "Our side confirms the dispute.")
    assert r_ok.returncode == 0, r_ok.stdout + r_ok.stderr
    assert json.loads(r_ok.stdout)["present_state"] == "disputed"

    ver = _payload(_rpc(srv, "verify_commitment", {"check_git_append_only": False}))
    assert ver["ok"] is True, ver["errors"]

    # verify catches a disputed row with no reason
    s = deals.deal_summary(repo, "deal-disp-1")
    row = ledger.sign_record({"record_type": "deal_update", "deal_id": "deal-disp-1", "sequence": 4, "state": "disputed",
                              "said_by": "agent", "first_record_sha256": s["first_record_sha256"],
                              "previous_record_sha256": s["steps"][-1]["payload_sha256"], "reason": "", "evidence": {},
                              "summary": "", "offer_sha256": "", "visibility": "public", "nonce": "x",
                              "recorded_utc": "2026-12-30T00:00:00+00:00"}, priv_path=priv, repo_root=repo)
    with (repo / "ledger" / "deal_updates.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, sort_keys=True) + "\n")
    badv = verify.verify_repo(repo, check_git_append_only=False)
    assert badv["ok"] is False and any("'disputed' requires a reason" in e for e in badv["errors"])


def test_u341_skills_exist_in_both_dirs() -> None:
    names = ("manage-deals", "what-to-publish", "update-instance", "verify-us")
    for n in names:
        a = ROOT / ".agents" / "skills" / n / "SKILL.md"
        c = ROOT / ".claude" / "skills" / n / "SKILL.md"
        assert a.is_file() and c.is_file(), n
        ta, tc = a.read_text(encoding="utf-8"), c.read_text(encoding="utf-8")
        assert ta == tc and ta.startswith(f"---\nname: {n}\ndescription: ") and len(ta) > 400, n
    # real commands are named in the guides
    assert "commit_deal" in (ROOT / ".agents/skills/manage-deals/SKILL.md").read_text()
    assert "update_from_template.py" in (ROOT / ".agents/skills/update-instance/SKILL.md").read_text()
    assert "verify_offer" in (ROOT / ".agents/skills/verify-us/SKILL.md").read_text()
    assert "private_terms/" in (ROOT / ".agents/skills/what-to-publish/SKILL.md").read_text()


def test_readme_says_an_agent_never_holds_our_key() -> None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "An outside agent's writing goes into our record by pull request or through our own server" in text
    assert "it never has our signing key in its hands" in text


def test_folder_readmes_exist_for_one_minute_reading() -> None:
    for rel in ("deals/README.md", "ledger/README.md", "proofs/README.md", "docs/README.md", "keys/README.md", "history/README.md"):
        p = ROOT / rel
        assert p.is_file() and len(p.read_text(encoding="utf-8")) > 80, rel
