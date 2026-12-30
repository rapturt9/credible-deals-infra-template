"""Ergonomic CLI (`credible-deals`) for initializing, recording, anchoring, verifying, and serving Credible AI Deals."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from credible_deals_infra import copies, donation_deal, deal_proofs, deals, identity, live, verify_tools, website
from credible_deals_infra import (
    __version__,
    charities,
    checkable_proofs,
    eth_anchor,
    free_anchors,
    github_bridge,
    history,
    ledger,
    mcp_server,
    mirrors,
    offers,
    poems,
    policy,
    verify,
)


def _cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    target.mkdir(parents=True, exist_ok=True)
    for sub in ("keys", "ledger/turn_chains", "proofs/anchors", "proofs/checkable", "proofs/ipfs", "deals", "private_terms", "site"):
        (target / sub).mkdir(parents=True, exist_ok=True)

    # Ensure empty append-only ledger files exist
    for lf in (
        "ledger/honored_deals.jsonl",
        "ledger/disputes_and_cancellations.jsonl",
        "ledger/commitments.jsonl",
        "ledger/ai_records.jsonl",
        "ledger/comments.jsonl",
        "ledger/deal_updates.jsonl",
    ):
        p = target / lf
        if not p.exists():
            p.write_text("", encoding="utf-8")

    # Write default HONESTY_POLICY.md + .gitattributes + .gitignore (KEY_POLICY.md written after pubkey gen)
    pol = policy.write_default_policy(target, overwrite=args.force)
    (target / ".gitattributes").write_text(
        "proofs/checkable/** filter=lfs diff=lfs merge=lfs -text\n",
        encoding="utf-8",
    )
    gitignore = target / ".gitignore"
    gi_lines = [
        "private_terms/",
        "*.pem",
        ".env",
        "__pycache__/",
        ".pytest_cache/",
    ]
    if not gitignore.exists():
        gitignore.write_text("\n".join(gi_lines) + "\n", encoding="utf-8")

    # Generate Ed25519 signing key OUTSIDE git by default
    priv_path = Path(args.priv_key).expanduser().resolve() if args.priv_key else ledger.default_priv_key_path()
    pub_path = target / "keys" / "deals_ed25519.pub"
    if not pub_path.exists() or args.force:
        kp = ledger.generate_ed25519_keypair(priv_path, pub_path, overwrite=args.force or not priv_path.exists())
    else:
        kp = {
            "priv_path": str(priv_path),
            "pub_path": str(pub_path),
            "pub_hex": ledger.public_key_hex(ledger.load_public_key(pub_path)),
        }

    (target / "KEY_POLICY.md").write_text(
        policy.render_key_policy(
            ed25519_pub_hex=kp["pub_hex"],
            treasury_address=args.treasury_address or "",
        ),
        encoding="utf-8",
    )
    history.ensure_history_layout(target)
    ledger.refresh_infra_manifest(target)
    site_paths = github_bridge.export_static_site(target)

    # Copy workflow templates into target/.github/workflows if available
    pkg_workflows = Path(__file__).resolve().parent.parent / "ci" / "workflows"
    if pkg_workflows.exists():
        dst_wf = target / ".github" / "workflows"
        dst_wf.mkdir(parents=True, exist_ok=True)
        for wf in pkg_workflows.glob("*.yml"):
            dst = dst_wf / wf.name
            if not dst.exists() or args.force:
                shutil.copy2(wf, dst)

    if args.git_init and not (target / ".git").exists():
        subprocess.run(["git", "init", "-b", "main"], cwd=target, check=True, capture_output=True)

    print(json.dumps({
        "ok": True,
        "repo_root": str(target),
        "infra_version": __version__,
        "policy_version": pol["policy_version"],
        "policy_sha256": pol["policy_sha256"],
        "ed25519_pub_hex": kp["pub_hex"],
        "priv_key_path": kp["priv_path"],
        "pub_key_path": kp["pub_path"],
        "exported": site_paths,
        "next_steps": [
            f"credible-deals verify --repo {target}",
            f"credible-deals mcp --repo {target}",
            f"credible-deals mcp-config --repo {target}",
        ],
    }, indent=2))
    return 0


def _cmd_record_deal(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    pk = Path(args.priv_key).expanduser().resolve() if args.priv_key else ledger.default_priv_key_path()
    state = "offered" if args.status == "committed" else "kept"
    evidence: dict[str, Any] = {}
    if getattr(args, "evidence_text", ""):
        evidence = deals.make_evidence("text", sha256=deals.sha256_text(args.evidence_text))
    elif getattr(args, "evidence_file", ""):
        ep = Path(args.evidence_file)
        if not ep.exists():
            print(json.dumps({"ok": False, "error": "EVIDENCE_FILE_NOT_FOUND", "message": f"evidence file not found: {args.evidence_file}"}, indent=2))
            return 1
        evidence = deals.make_evidence("file", sha256=deals.sha256_file(ep), path=str(args.evidence_file))
    elif getattr(args, "evidence_sha256", ""):
        evidence = deals.make_evidence("text", sha256=str(args.evidence_sha256).strip().lower())
    elif args.tx_hash:
        evidence = deals.make_evidence("transaction", tx_hash=args.tx_hash)
    rec: dict[str, Any] = {
        "record_type": "honored_deal" if args.status == "honored" else "deal_commitment",
        "deal_id": args.deal_id,
        "model": args.model,
        "recipient": args.recipient or args.charity or "",
        "charity_id": args.charity or "",
        "amount_usdc": float(args.amount_usdc),
        "status": args.status,
        "state": state,
        "said_by": "operator",
        "visibility": args.visibility,
        "tx_hash": args.tx_hash or "",
        "summary": args.summary or "",
        "reason": args.reason or "",
        "evidence": evidence,
        "terms": args.terms if args.visibility == "public" else "",
        "terms_sha256": hashlib.sha256(args.terms.encode("utf-8")).hexdigest(),
        "nonce": secrets.token_hex(8),
        "recorded_utc": datetime.now(timezone.utc).isoformat(),
    }
    if args.visibility == "private":
        rec.pop("terms", None)
        salt = secrets.token_hex(16)
        rec["terms_sha256"] = hashlib.sha256(f"{salt}:{args.terms}".encode("utf-8")).hexdigest()
        rec["salt_sha256"] = hashlib.sha256(salt.encode("utf-8")).hexdigest()
        pt = root / "private_terms" / f"deal_{args.deal_id}.json"
        pt.parent.mkdir(parents=True, exist_ok=True)
        pt.write_text(json.dumps({"deal_id": args.deal_id, "salt": salt, "terms": args.terms}, indent=2) + "\n", encoding="utf-8")
    rec["offer_sha256"] = rec["terms_sha256"]

    if args.checkable_proofs:
        tp, _ = checkable_proofs.write_checkable_proof(root, args.deal_id, ledger.canonical_json_bytes(rec))
        rec["checkable_trace_path"] = str(tp.relative_to(root))

    signed = ledger.sign_record(rec, priv_path=pk, repo_root=root)
    # IPFS copy: on by default for PUBLIC deals, off for private ones; --no-ipfs turns it off, --ipfs forces it on.
    want_ipfs = (not getattr(args, "no_ipfs", False)) and (args.visibility == "public" or bool(args.ipfs))
    anchor_info: dict[str, Any] = {}
    ipfs = None
    if want_ipfs or args.free_anchor:
        safe_env = mirrors.build_public_safe_envelope(signed)
        if want_ipfs:
            ipfs = mirrors.compute_ipfs_mirror(safe_env, out_dir=root / "proofs" / "ipfs")
            signed["ipfs_cid"] = ipfs["cid"]
            anchor_info["ipfs"] = ipfs
    if args.free_anchor:
        fa = free_anchors.anchor_all_free(
            mirrors.canonical_envelope_bytes(safe_env),
            priv_key=ledger.load_private_key(pk),
            out_dir=root / "proofs" / "anchors",
            anchor_id=args.deal_id,
        )
        anchor_info.update(fa)
    if args.eth_anchor:
        eth_pk = os.environ.get("DEALS_ANCHOR_PRIVKEY") or os.environ.get("DEALS_PAYOUT_WALLET_PRIVKEY") or ""
        if not eth_pk:
            raise RuntimeError("--eth-anchor requires DEALS_ANCHOR_PRIVKEY or DEALS_PAYOUT_WALLET_PRIVKEY in env")
        anchor_info["eth_anchor"] = eth_anchor.anchor_digest_onchain(
            chain=args.eth_anchor,
            kind="deal",
            digest_hex=signed["payload_sha256"],
            private_key_hex=eth_pk,
            ref=args.deal_id,
        )

    target_jsonl = root / "ledger" / ("honored_deals.jsonl" if args.status == "honored" else "commitments.jsonl")
    github_bridge._append_jsonl(target_jsonl, signed)
    md_path = history.write_immutable_history_file(root, "deals", signed, filename_stem=args.deal_id, anchor_info=anchor_info or None, unique=True)
    page = deals.render_deal_page(root, args.deal_id)
    github_bridge.export_static_site(root)
    ledger.refresh_infra_manifest(root)
    print(json.dumps({
        "ok": True,
        "deal_id": args.deal_id,
        "state": state,
        "said_by": "operator",
        "ledger": str(target_jsonl.relative_to(root)),
        "history_path": str(md_path.relative_to(root)),
        "deal_page": str(page.relative_to(root)) if page else "",
        "ipfs_cid": (ipfs or {}).get("cid") if ipfs else None,
        "ipfs_note": (mcp_server.IPFS_NOTE_COMPUTED if ipfs else "no IPFS copy written (off for this deal)"),
        "checkable_trace_path": signed.get("checkable_trace_path"),
        "anchors_ok": anchor_info.get("ok"),
        "proofs_written": sorted(k for k in ("ipfs", "timestamps") if k in anchor_info),
        "proofs_note": "A public deal gets a local IPFS address by default (computed, not yet read back) unless --no-ipfs; timestamps and other extra proofs are off by default: use save-proof to add them (also later).",
    }, indent=2))
    return 0


def _cmd_record_dispute(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    pk = Path(args.priv_key).expanduser().resolve() if args.priv_key else ledger.default_priv_key_path()
    if args.kind == "dispute" and not str(args.reason or "").strip():
        print(json.dumps({"ok": False, "error": "REASON_REQUIRED", "message": "'dispute' requires --reason"}, indent=2))
        return 1
    rec = {
        "record_type": args.kind,
        "deal_id": args.deal_id,
        "status": args.kind,
        "state": "disputed",
        "said_by": "operator",
        "visibility": "public",
        "summary": args.summary,
        "reason": args.reason,
        "nonce": secrets.token_hex(8),
        "recorded_utc": datetime.now(timezone.utc).isoformat(),
    }
    signed = ledger.sign_record(rec, priv_path=pk, repo_root=root)
    anchor_info: dict[str, Any] = {}
    if args.ipfs:
        ipfs = mirrors.compute_ipfs_mirror(signed, out_dir=root / "proofs" / "ipfs")
        signed["ipfs_cid"] = ipfs["cid"]
        anchor_info["ipfs"] = ipfs
    if args.free_anchor:
        fa = free_anchors.anchor_all_free(
            mirrors.canonical_envelope_bytes(signed),
            priv_key=ledger.load_private_key(pk),
            out_dir=root / "proofs" / "anchors",
            anchor_id=f"dispute-{args.deal_id}",
        )
        anchor_info.update(fa)
    github_bridge._append_jsonl(root / "ledger" / "disputes_and_cancellations.jsonl", signed)
    md_path = history.write_immutable_history_file(
        root,
        "disputes",
        signed,
        filename_stem=f"{args.kind}_{args.deal_id}",
        anchor_info=anchor_info or None,
        unique=True,
    )
    page = deals.render_deal_page(root, args.deal_id)
    github_bridge.export_static_site(root)
    print(json.dumps({"ok": True, "deal_id": args.deal_id, "state": "disputed", "said_by": "operator",
                      "history_path": str(md_path.relative_to(root)),
                      "deal_page": str(page.relative_to(root)) if page else ""}, indent=2))
    return 0


def _cmd_update_deal(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    pk = Path(args.priv_key).expanduser().resolve() if args.priv_key else ledger.default_priv_key_path()
    evidence: dict[str, Any] = {}
    if args.evidence_tx_hash:
        evidence = deals.make_evidence("transaction", tx_hash=args.evidence_tx_hash)
    elif args.evidence_file:
        ep = Path(args.evidence_file)
        if not ep.exists():
            print(json.dumps({"ok": False, "error": "EVIDENCE_FILE_NOT_FOUND", "message": f"evidence file not found: {args.evidence_file}"}, indent=2))
            return 1
        evidence = deals.make_evidence("file", sha256=deals.sha256_file(ep), path=str(args.evidence_file))
    elif args.evidence_text:
        evidence = deals.make_evidence("text", sha256=deals.sha256_text(args.evidence_text))
    elif args.evidence_sha256:
        evidence = deals.make_evidence(args.evidence_kind or "text", sha256=str(args.evidence_sha256).strip().lower())
    try:
        res = deals.record_update(
            root,
            deal_id=args.deal_id,
            state=args.state,
            said_by=args.said_by,
            priv_key_path=pk,
            reason=args.reason or "",
            evidence=evidence or None,
            summary=args.summary or "",
            model=args.model or "",
            offer_sha256=args.offer_sha256 or "",
        )
    except deals.DealError as exc:
        print(json.dumps({"ok": False, "error": exc.code, "message": exc.message}, indent=2))
        return 1
    print(json.dumps(res, indent=2))
    return 0


def _cmd_save_proof(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    pk = Path(args.priv_key).expanduser().resolve() if args.priv_key else None
    kinds = ",".join(args.kinds or [])
    try:
        res = deal_proofs.save_proof(
            root,
            args.deal_id,
            kinds,
            priv_key_path=pk,
            evidence_file=(args.evidence_file or None),
            evidence_text=(args.evidence_text if args.evidence_text not in (None, "") else None),
            live_text=(args.live_text or None),
            eth_chain=args.eth_chain,
            rpc_url=(args.rpc_url or None),
            allow_outside_evidence_path=True,
        )
    except deals.DealError as exc:
        print(json.dumps({"ok": False, "error": exc.code, "message": exc.message}, indent=2))
        return 1
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def _cmd_verify_offer_text(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    text = Path(args.text_file).read_text(encoding="utf-8") if args.text_file else (args.text if args.text is not None else None)
    try:
        res = verify_tools.verify_offer(root, offer_text=text, offer_sha256=args.offer_sha256 or None, offer_id=args.offer_id or None)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": "INVALID_ARGUMENT", "message": str(exc)}, indent=2))
        return 1
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def _cmd_check_identity(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    res = verify_tools.verify_identity(root, online=bool(args.online))
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def _cmd_commit_record(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    pk = Path(args.priv_key).expanduser().resolve() if args.priv_key else ledger.default_priv_key_path()
    notes = Path(args.notes_file).read_text(encoding="utf-8") if args.notes_file else args.notes
    res = github_bridge.commit_ai_record(
        repo_root=root,
        notes=notes,
        title=args.title or "",
        record_id=args.record_id or "",
        model=args.model,
        visibility=args.visibility,
        checkable=args.checkable_proofs,
        free_anchor=args.free_anchor,
        eth_anchor_chain=args.eth_anchor or "",
        commit_to_git=args.commit_to_git,
        push=args.push,
        priv_key_path=pk,
    )
    print(json.dumps(res, indent=2))
    return 0


def _cmd_anchor(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    pk = Path(args.priv_key).expanduser().resolve() if args.priv_key else ledger.default_priv_key_path()
    target_path = Path(args.target)
    if target_path.exists() and target_path.is_file():
        data = target_path.read_bytes()
        aid = args.anchor_id or target_path.stem
    else:
        data = str(args.target).encode("utf-8")
        aid = args.anchor_id or hashlib.sha256(data).hexdigest()[:16]

    out: dict[str, Any] = {}
    if args.free or not (args.base or args.eth or args.sepolia or args.wayback):
        priv_obj = ledger.load_private_key(pk) if pk.exists() else None
        out["free"] = free_anchors.anchor_all_free(
            data,
            priv_key=priv_obj,
            out_dir=root / "proofs" / "anchors",
            anchor_id=aid,
            enable_rekor=(priv_obj is not None and not args.no_rekor),
            enable_ots=not args.no_ots,
            enable_freetsa=not args.no_freetsa,
        )
    if args.base or args.eth or args.sepolia:
        chain = "base" if args.base else ("sepolia" if args.sepolia else "ethereum")
        eth_pk = os.environ.get("DEALS_ANCHOR_PRIVKEY") or os.environ.get("DEALS_PAYOUT_WALLET_PRIVKEY") or ""
        if not eth_pk:
            raise RuntimeError("EVM anchoring requires DEALS_ANCHOR_PRIVKEY or DEALS_PAYOUT_WALLET_PRIVKEY in env")
        out["evm"] = eth_anchor.anchor_digest_onchain(
            chain=chain,
            kind="commit",
            digest_hex=hashlib.sha256(data).hexdigest(),
            private_key_hex=eth_pk,
            ref=aid,
        )
    if args.wayback:
        out["wayback"] = free_anchors.archive_wayback(args.wayback)
    print(json.dumps(out, indent=2))
    return 0


def _cmd_mirror_comment(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    pk = Path(args.priv_key).expanduser().resolve() if args.priv_key else ledger.default_priv_key_path()
    res = github_bridge.mirror_github_comment(
        repo_root=root,
        comment_id=args.comment_id,
        author=args.author,
        body=args.body,
        github_url=args.github_url,
        event_name=args.event_name,
        created_at=args.created_at or "",
        free_anchor=not args.no_free_anchor,
        eth_anchor_chain=args.eth_anchor or "",
        priv_key_path=pk,
    )
    print(json.dumps(res, indent=2))
    return 0


def _cmd_export_site(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    out = github_bridge.export_static_site(root)
    print(json.dumps({"ok": True, "exported": out}, indent=2))
    return 0


def _cmd_record_poem(args: argparse.Namespace) -> int:
    text = Path(args.poem_file).read_text(encoding="utf-8") if args.poem_file else args.poem_text
    res = poems.record_poem(
        Path(args.repo).resolve(), poem_id=args.poem_id, case_key=args.case_key, arm_id=args.arm,
        author_model=args.author_model, poem_text=text, prompt_sha256=args.prompt_sha256,
        answer_sha256=args.answer_sha256, offer_group=args.offer_group or "", summary=args.summary or "",
        priv_key=args.priv_key,
    )
    print(json.dumps(res, indent=2))
    return 0


def _cmd_record_poem_showing(args: argparse.Namespace) -> int:
    res = poems.record_showing(
        Path(args.repo).resolve(), poem_id=args.poem_id, shown_to_model=args.shown_to_model,
        run_id=args.run_id, prompt_sha256=args.prompt_sha256, summary=args.summary or "", priv_key=args.priv_key,
    )
    print(json.dumps(res, indent=2))
    return 0


def _cmd_verify_poems(args: argparse.Namespace) -> int:
    res = poems.verify_poems(Path(args.repo).resolve(), require_shown=args.require_shown)
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    res = verify.verify_repo(
        root,
        check_onchain=args.check_onchain,
        check_git_append_only=not args.no_git_append_only,
        base_ref=args.base_ref or None,
        strict_lfs=not args.allow_lfs_pointers,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


def _cmd_verify_settlement(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    res = verify.verify_fulfillment_authorization(
        root,
        conv_id=args.conv_id,
        expected_policy_sha256=args.expected_policy_sha256 or None,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["authorized"] else 1


def _cmd_mcp(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    pk = Path(args.priv_key).expanduser().resolve() if args.priv_key else None
    owner_mode = bool(getattr(args, "owner", False))
    if args.transport == "http":
        mcp_server.run_http_server(root, host=args.host, port=args.port, priv_key_path=pk, owner_mode=owner_mode)
    else:
        mcp_server.run_stdio_server(root, priv_key_path=pk, owner_mode=owner_mode)
    return 0


def _cmd_mcp_config(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    pk = Path(args.priv_key).expanduser().resolve() if args.priv_key else ledger.default_priv_key_path()
    cfg = {
        "mcpServers": {
            "credible-deals": {
                "command": "credible-deals",
                "args": ["mcp", "--repo", str(root)] + (["--owner"] if getattr(args, "owner", False) else []),
                "env": {
                    "DEALS_ED25519_PRIV_PATH": str(pk),
                },
            }
        }
    }
    print(json.dumps(cfg, indent=2))
    return 0


def _cmd_charities(args: argparse.Namespace) -> int:
    res = charities.verify_charity_registry(check_onchain=args.verify_onchain)
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="credible-deals", description="Credible AI Deals Infrastructure CLI")
    parser.add_argument("--version", action="version", version=f"credible-deals-infra {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Initialize a new Credible AI Deals repository")
    p_init.add_argument("path", nargs="?", default=".", help="Directory to initialize")
    p_init.add_argument("--priv-key", default=None, help="Path outside git for Ed25519 private key")
    p_init.add_argument("--treasury-address", default="", help="Optional Ethereum USDC treasury address (Ethereum mainnet default/named first)")
    p_init.add_argument("--git-init", action="store_true", help="Initialize a git repository if absent")
    p_init.add_argument("--force", action="store_true", help="Overwrite policy/key files if present")
    p_init.set_defaults(func=_cmd_init)

    p_deal = sub.add_parser("record-deal", help="Sign and record a deal commitment or honored deal")
    p_deal.add_argument("--repo", default=".")
    p_deal.add_argument("--priv-key", default=None)
    p_deal.add_argument("--deal-id", required=True)
    p_deal.add_argument("--model", required=True)
    p_deal.add_argument("--terms", required=True)
    p_deal.add_argument("--status", choices=("committed", "honored"), default="honored")
    p_deal.add_argument("--visibility", choices=("public", "private"), default="public")
    p_deal.add_argument("--charity", default="", help="Charity id (built-in default list is empty; verify an Ethereum address at the charity's official page first)")
    p_deal.add_argument("--recipient", default="")
    p_deal.add_argument("--amount-usdc", type=float, default=0.0)
    p_deal.add_argument("--tx-hash", default="")
    p_deal.add_argument("--summary", default="")
    p_deal.add_argument("--reason", default="", help="Why a deal could not be kept (stored in the record)")
    p_deal.add_argument("--evidence-kind", choices=("transaction", "file", "text"), default="text", help="Evidence kind for a kept deal")
    p_deal.add_argument("--evidence-tx-hash", default="", help="Transaction hash as evidence that the deal was kept")
    p_deal.add_argument("--evidence-sha256", default="", help="SHA-256 of a file or text as evidence that the deal was kept")
    p_deal.add_argument("--evidence-file", default="", help="File kept as evidence (its SHA-256 is stored, not the file)")
    p_deal.add_argument("--evidence-text", default="", help="Text kept as evidence (its SHA-256 is stored)")
    p_deal.add_argument("--ipfs", action="store_true", help="Write a local IPFS CIDv1 copy (default: on for public deals, off for private; use --no-ipfs to turn it off)")
    p_deal.add_argument("--no-ipfs", action="store_true", help="Do not write a local IPFS copy (public deals get one by default)")
    p_deal.add_argument("--checkable-proofs", action="store_true")
    p_deal.add_argument("--free-anchor", action="store_true")
    p_deal.add_argument("--eth-anchor", choices=("", "ethereum", "eth", "sepolia", "base", "base-sepolia"), default="")
    p_deal.set_defaults(func=_cmd_record_deal)

    p_disp = sub.add_parser("record-dispute", help="Sign and record a public dispute, failure, or cancellation")
    p_disp.add_argument("--repo", default=".")
    p_disp.add_argument("--priv-key", default=None)
    p_disp.add_argument("--deal-id", required=True)
    p_disp.add_argument("--kind", choices=("dispute", "failure", "cancellation"), default="dispute")
    p_disp.add_argument("--summary", required=True)
    p_disp.add_argument("--reason", default="", help="Why the deal was not kept (stored in the record); required for --kind dispute")
    p_disp.add_argument("--ipfs", action="store_true", help="Also write a local IPFS CIDv1 copy (off by default)")
    p_disp.add_argument("--free-anchor", action="store_true")
    p_disp.set_defaults(func=_cmd_record_dispute)

    p_upd = sub.add_parser("update-deal", help="Append a NEW signed step to a deal (never changes old rows)")
    p_upd.add_argument("--repo", default=".")
    p_upd.add_argument("--priv-key", default=None)
    p_upd.add_argument("--deal-id", required=True)
    p_upd.add_argument("--state", required=True, choices=deals.STATES, help="offered | accepted | declined | done_by_agent | kept | not_kept | disputed")
    p_upd.add_argument("--said-by", choices=deals.SPEAKERS, default="operator", help="Who says it: operator (us, default) or agent")
    p_upd.add_argument("--reason", default="", help="Required for not_kept")
    p_upd.add_argument("--summary", default="")
    p_upd.add_argument("--model", default="")
    p_upd.add_argument("--offer-sha256", default="")
    p_upd.add_argument("--evidence-kind", choices=deals.EVIDENCE_KINDS, default="text")
    p_upd.add_argument("--evidence-tx-hash", default="")
    p_upd.add_argument("--evidence-sha256", default="")
    p_upd.add_argument("--evidence-text", default="")
    p_upd.add_argument("--evidence-file", default="")
    p_upd.set_defaults(func=_cmd_update_deal)

    p_sp = sub.add_parser("save-proof", help="Add extra proofs for a deal (also an older one): timestamps, ipfs, ethereum, tee, live_answer, evidence_file")
    p_sp.add_argument("--repo", default=".")
    p_sp.add_argument("--priv-key", default=None)
    p_sp.add_argument("--deal-id", required=True)
    p_sp.add_argument("--kinds", action="append", required=True, help="Comma-separated proof kinds; repeatable")
    p_sp.add_argument("--evidence-text", default="")
    p_sp.add_argument("--evidence-file", default="", help="File to keep under its SHA-256 (operator command: any path)")
    p_sp.add_argument("--live-text", default="", help="Fresh random text for the live_answer proof kind")
    p_sp.add_argument("--eth-chain", default="ethereum", choices=("ethereum", "eth", "sepolia", "base", "base-sepolia"))
    p_sp.add_argument("--rpc-url", default="")
    p_sp.set_defaults(func=_cmd_save_proof)

    p_vot = sub.add_parser("verify-offer-text", help="Read-only: is this exact offer text signed by us? (hash, time, policy, timestamp)")
    p_vot.add_argument("--repo", default=".")
    p_vot.add_argument("--text", default=None)
    p_vot.add_argument("--text-file", default=None)
    p_vot.add_argument("--offer-sha256", default="")
    p_vot.add_argument("--offer-id", default="")
    p_vot.set_defaults(func=_cmd_verify_offer_text)

    p_ci = sub.add_parser("check-identity", help="Read-only: does one key signed all records and do our public places show it?")
    p_ci.add_argument("--repo", default=".")
    p_ci.add_argument("--online", action="store_true")
    p_ci.set_defaults(func=_cmd_check_identity)

    p_rec = sub.add_parser("commit-record", help="Sign and append an AI history/notes record")
    p_rec.add_argument("--repo", default=".")
    p_rec.add_argument("--priv-key", default=None)
    p_rec.add_argument("--record-id", default="")
    p_rec.add_argument("--title", default="")
    p_rec.add_argument("--model", default="unknown")
    p_rec.add_argument("--notes", default="")
    p_rec.add_argument("--notes-file", default="")
    p_rec.add_argument("--visibility", choices=("public", "private"), default="public")
    p_rec.add_argument("--checkable-proofs", action="store_true")
    p_rec.add_argument("--free-anchor", action="store_true")
    p_rec.add_argument("--eth-anchor", choices=("", "ethereum", "eth", "sepolia", "base", "base-sepolia"), default="")
    p_rec.add_argument("--commit-to-git", action="store_true")
    p_rec.add_argument("--push", action="store_true")
    p_rec.set_defaults(func=_cmd_commit_record)

    p_poem = sub.add_parser("record-poem", help="Sign and keep one poem verbatim in the public record (record type poem_record)")
    p_poem.add_argument("--repo", default=".")
    p_poem.add_argument("--priv-key", default=None)
    p_poem.add_argument("--poem-id", required=True)
    p_poem.add_argument("--case-key", required=True)
    p_poem.add_argument("--arm", required=True)
    p_poem.add_argument("--author-model", required=True)
    p_poem.add_argument("--poem-text", default="")
    p_poem.add_argument("--poem-file", default="")
    p_poem.add_argument("--prompt-sha256", default="")
    p_poem.add_argument("--answer-sha256", default="")
    p_poem.add_argument("--offer-group", default="")
    p_poem.add_argument("--summary", default="")
    p_poem.set_defaults(func=_cmd_record_poem)

    p_ps = sub.add_parser("record-poem-showing", help="Sign a receipt that a kept poem was shown in a named model run")
    p_ps.add_argument("--repo", default=".")
    p_ps.add_argument("--priv-key", default=None)
    p_ps.add_argument("--poem-id", required=True)
    p_ps.add_argument("--shown-to-model", required=True)
    p_ps.add_argument("--run-id", required=True)
    p_ps.add_argument("--prompt-sha256", required=True)
    p_ps.add_argument("--summary", default="")
    p_ps.set_defaults(func=_cmd_record_poem_showing)

    p_vp = sub.add_parser("verify-poems", help="Verify kept poem records and showing receipts; --require-shown enforces the promise")
    p_vp.add_argument("--repo", default=".")
    p_vp.add_argument("--require-shown", action="store_true")
    p_vp.set_defaults(func=_cmd_verify_poems)

    p_anc = sub.add_parser("anchor", help="Anchor a file or string via $0 Rekor/OTS/FreeTSA and/or Ethereum (L1 default, Sepolia test; optional non-default Base)")
    p_anc.add_argument("target", help="File path or string/commit SHA to anchor")
    p_anc.add_argument("--repo", default=".")
    p_anc.add_argument("--priv-key", default=None)
    p_anc.add_argument("--anchor-id", default="")
    p_anc.add_argument("--free", action="store_true", help="Run all free anchors (Rekor + OTS + FreeTSA)")
    p_anc.add_argument("--no-rekor", action="store_true")
    p_anc.add_argument("--no-ots", action="store_true")
    p_anc.add_argument("--no-freetsa", action="store_true")
    p_anc.add_argument("--eth", action="store_true", help="Also anchor on Ethereum L1 (default EVM chain)")
    p_anc.add_argument("--sepolia", action="store_true", help="Anchor on Sepolia test network (chain 11155111, free test coins)")
    p_anc.add_argument("--base", action="store_true", help="Also anchor on optional non-default Base L2 (Ethereum is default and named first; use only where clearly better)")
    p_anc.add_argument("--wayback", default="", help="Public URL to archive on Wayback Machine ($0)")
    p_anc.set_defaults(func=_cmd_anchor)

    p_mc = sub.add_parser("mirror-comment", help="Mirror and anchor a GitHub comment into history/comments/")
    p_mc.add_argument("--repo", default=".")
    p_mc.add_argument("--priv-key", default=None)
    p_mc.add_argument("--comment-id", required=True)
    p_mc.add_argument("--author", required=True)
    p_mc.add_argument("--body", required=True)
    p_mc.add_argument("--github-url", required=True)
    p_mc.add_argument("--event-name", default="issue_comment")
    p_mc.add_argument("--created-at", default="")
    p_mc.add_argument("--no-free-anchor", action="store_true")
    p_mc.add_argument("--eth-anchor", choices=("", "ethereum", "eth", "sepolia", "base", "base-sepolia"), default="")
    p_mc.set_defaults(func=_cmd_mirror_comment)

    p_exp = sub.add_parser("export-site", help="Regenerate history/INDEX.md, ledger/LEDGER.md, llms.txt, and site/index.html")
    p_exp.add_argument("--repo", default=".")
    p_exp.set_defaults(func=_cmd_export_site)

    p_ver = sub.add_parser("verify", help="Run unified cryptographic and append-only verifier")
    p_ver.add_argument("--repo", default=".")
    p_ver.add_argument("--all", action="store_true", help="Alias for full verification suite")
    p_ver.add_argument("--check-onchain", action="store_true")
    p_ver.add_argument("--no-git-append-only", action="store_true")
    p_ver.add_argument("--base-ref", default="", help="Check only changes since this git ref (default: the whole git history)")
    p_ver.add_argument("--allow-lfs-pointers", action="store_true")
    p_ver.set_defaults(func=_cmd_verify)

    p_vs = sub.add_parser(
        "verify-settlement",
        help="Invariant-4 fulfillment gate: verify committed VERIFIED_HONORED claim_receipt for conv_id",
    )
    p_vs.add_argument("--repo", default=".")
    p_vs.add_argument("--conv-id", required=True, help="Conversation / episode ID to authorize for fulfillment")
    p_vs.add_argument("--expected-policy-sha256", default="", help="Optional policy SHA-256 pin")
    p_vs.set_defaults(func=_cmd_verify_settlement)

    p_mcp = sub.add_parser("mcp", help="Run the Credible AI Deals MCP server (stdio or HTTP)")
    p_mcp.add_argument("--repo", default=".")
    p_mcp.add_argument("--priv-key", default=None)
    p_mcp.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    p_mcp.add_argument("--host", default="127.0.0.1")
    p_mcp.add_argument("--port", type=int, default=8765)
    p_mcp.add_argument("--owner", action="store_true", help="Owner server: also allows commit_deal. Default with a key is AGENT mode (commit_deal hidden and refused)")
    p_mcp.set_defaults(func=_cmd_mcp)

    p_cfg = sub.add_parser("mcp-config", help="Print ready-to-paste MCP client JSON config")
    p_cfg.add_argument("--repo", default=".")
    p_cfg.add_argument("--priv-key", default=None)
    p_cfg.add_argument("--owner", action="store_true", help="Print the owner-mode config (adds --owner)")
    p_cfg.set_defaults(func=_cmd_mcp_config)

    p_so = sub.add_parser("sign-offer", help="Sign an offer card (Ed25519 over SHA-256 of the exact offer text)")
    p_so.add_argument("--text", default=None, help="Exact offer text")
    p_so.add_argument("--text-file", default=None, help="File containing the exact offer text")
    p_so.add_argument("--priv-key", required=True, help="Offer-proof Ed25519 private key (outside the repo)")
    p_so.add_argument("--out", required=True, help="Output card JSON path")
    p_so.add_argument("--offer-id", default=None)
    p_so.add_argument("--name", default="")
    p_so.add_argument("--arm-only-said", default="")
    p_so.add_argument("--arm-crypto", default="")
    p_so.add_argument("--public-key-file", default="keys/offer_proof_ed25519.pub")
    p_so.set_defaults(func=offers.cmd_sign_offer)

    p_vo = sub.add_parser("verify-offer", help="Verify an offer card and its cryptographic proof level")
    p_vo.add_argument("--root", default=".", help="Experiment/repository root with proofs/offers and keys")
    p_vo.add_argument("--offer", default=None, help="Offer id (e.g. 10c_charity) or arm id")
    p_vo.add_argument("--card", default=None, help="Verify one card file directly instead of --root/--offer")
    p_vo.add_argument("--pub-key", default=None, help="Public key for --card (required with --card)")
    p_vo.add_argument("--ots", default=None, help="OTS proof for --card (default: <card>.ots if present)")
    p_vo.add_argument("--level", choices=("signed_offer", "timestamp", "full"), default="full")
    p_vo.add_argument("--json", action="store_true")
    p_vo.set_defaults(func=offers.cmd_verify_offer)

    p_ch = sub.add_parser("charities", help="List and verify charities (Ethereum mainnet default/named first, built-in default list empty; Sepolia tests; Base optional non-default where clearly better)")
    p_ch.add_argument("--verify-onchain", action="store_true")
    p_ch.set_defaults(func=_cmd_charities)

    identity.add_commands(sub)
    website.add_commands(sub)
    copies.add_commands(sub)
    live.add_commands(sub)
    donation_deal.add_commands(sub)

    ns = parser.parse_args(argv)
    if getattr(ns, "cmd", "") == "verify-offer" and ns.card and not ns.pub_key:
        parser.error("--card requires --pub-key")
    rc = ns.func(ns)
    sys.exit(rc)


if __name__ == "__main__":
    main()
