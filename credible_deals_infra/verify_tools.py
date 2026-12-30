"""Read-only checks a model or a stranger can run without any key.

- verify_offer(root, offer_text | offer_sha256 | offer_id): is this exact offer text signed by us?
  Which hash, when, under which policy version, and does it have an outside timestamp?
- who_signed(root, deal_id | record_id | offer_id | offer_text): which key signed it, does that key
  lead back to our root key, and what is the identity statement?
- verify_identity(root, online=False, ...): one key signed the whole history; the signed statement,
  our public places (e.g. the GitHub account) and the key line shown there.
- check_donation_deal(root, contract, deal_id, chain="ethereum", offer_sha256=""): read a donation
  deal from its smart contract on Ethereum (read-only; it never sends money).

None of these need a private key and none of them write anything.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable

from credible_deals_infra import donation_deal, eth_anchor, identity, ledger, offers, policy

OFFERS_DIR = "proofs/offers"
HEX64 = re.compile(r"[0-9a-f]{64}")
ADDRESS_RX = re.compile(r"0x[0-9a-fA-F]{40}")
LEDGERS = (
    "ledger/honored_deals.jsonl",
    "ledger/disputes_and_cancellations.jsonl",
    "ledger/commitments.jsonl",
    "ledger/deal_updates.jsonl",
    "ledger/ai_records.jsonl",
    "ledger/live_answers.jsonl",
    "ledger/comments.jsonl",
)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def _outside_timestamp_for_card(card_path: Path) -> dict[str, Any]:
    """Does this offer card have an outside timestamp? Say plainly when it has none."""
    up = Path(str(card_path) + ".upgraded.ots")
    plain = Path(str(card_path) + ".ots")
    ots = up if up.exists() else (plain if plain.exists() else None)
    if ots is None:
        return {"outside_timestamp": "none", "timestamp_note": "no outside timestamp", "ots_file": ""}
    ok_bind, msg_bind = offers.ots_digest_binding(ots, offers.sha256_bytes(card_path.read_bytes()))
    info = offers.inspect_ots(ots)
    return {
        "outside_timestamp": info.get("status", "unknown"),
        "ots_file": ots.name,
        "ots_binds_card": bool(ok_bind),
        "ots_check": msg_bind,
        "ots_blocks": info.get("blocks", []),
        "timestamp_note": "outside timestamp present (" + str(info.get("status", "unknown")) + ")",
    }


def _outside_timestamp_for_record(root: Path, rid: str) -> dict[str, Any]:
    anchors = root / "proofs" / "anchors"
    found = []
    for suffix, what in ((".upgraded.ots", "bitcoin_block_attested"), (".ots", "opentimestamps"), (".tsr", "freetsa"), (".anchor.json", "anchor_bundle")):
        p = anchors / f"{rid}{suffix}"
        if p.exists():
            found.append({"file": f"proofs/anchors/{p.name}", "kind": what})
    if not found:
        return {"outside_timestamp": "none", "timestamp_note": "no outside timestamp", "timestamp_files": []}
    return {"outside_timestamp": "present", "timestamp_note": "outside timestamp files present", "timestamp_files": found}


def verify_offer(
    root: Path,
    *,
    offer_text: str | None = None,
    offer_sha256: str | None = None,
    offer_id: str | None = None,
) -> dict[str, Any]:
    """Is this exact offer text signed by us? Returns hash, time, policy version and timestamp state."""
    root = Path(root)
    have_text = offer_text is not None and offer_text != ""
    if have_text:
        sha = hashlib.sha256(str(offer_text).encode("utf-8")).hexdigest()
    elif offer_sha256:
        sha = str(offer_sha256).strip().lower()
        if not HEX64.fullmatch(sha):
            raise ValueError("offer_sha256 must be 64 hex characters")
    elif offer_id:
        sha = ""  # look the card up by offer_id; its own offer_sha256 is checked below
    else:
        raise ValueError("give offer_text (the exact offer text) or offer_sha256 or offer_id")
    try:
        pol = policy.load_policy(root)
    except Exception:
        pol = {"policy_version": "", "policy_sha256": ""}
    chain, _chain_errs = identity.key_chain(root) if (root / "keys" / "deals_ed25519.pub").exists() else ({}, [])
    root_hex = identity.current_key(root) if (root / "keys" / "deals_ed25519.pub").exists() else ""

    matches: list[dict[str, Any]] = []
    odir = root / OFFERS_DIR
    if odir.is_dir():
        for cp in sorted(odir.glob("*.json")):
            try:
                card = json.loads(cp.read_text(encoding="utf-8"))
            except ValueError:
                continue
            if card.get("schema") != "deals-offer-card-v1":
                continue
            cid = str(card.get("offer_id") or cp.stem)
            if offer_id and offer_id not in (cid, cp.stem):
                continue
            ctext = str(card.get("offer_text", ""))
            if have_text and ctext != offer_text:
                continue
            if not have_text and sha and card.get("offer_sha256") != sha:
                continue
            text_sha = hashlib.sha256(ctext.encode("utf-8")).hexdigest()
            text_ok = text_sha == card.get("offer_sha256") and (not sha or text_sha == sha)
            pub = str(card.get("offer_public_key_hex") or "")
            try:
                signed = identity._good(pub, card.get("sig_ed25519_hex"), bytes.fromhex(str(card.get("offer_sha256") or "")))
            except Exception:
                signed = False
            ours, why = identity.speaks_for_us(root, pub, "offers") if root_hex else (False, "no root key in this copy")
            ts = _outside_timestamp_for_card(cp)
            matches.append({
                "source": "offer_card",
                "offer_id": cid,
                "path": cp.relative_to(root).as_posix(),
                "offer_sha256": card.get("offer_sha256"),
                "signed_utc": card.get("signed_utc", ""),
                "signature_good": bool(signed),
                "from_us": bool(ours),
                "why": why,
                "offer_key_hex": pub,
                "offer_text_unchanged": bool(text_ok),
                "ok": bool(text_ok and signed and ours),
                **ts,
            })

    for rel in ("ledger/commitments.jsonl", "ledger/honored_deals.jsonl", "ledger/deal_updates.jsonl"):
        if not sha:
            break
        for rec in _read_jsonl(root / rel):
            if rec.get("record_type") == "claim_receipt":
                continue
            terms = str(rec.get("terms") or "")
            hit = False
            if have_text and rec.get("visibility", "public") == "public" and terms == offer_text:
                hit = True
            elif rec.get("terms_sha256") == sha or rec.get("offer_sha256") == sha:
                hit = True
            if not hit:
                continue
            if offer_id and str(rec.get("deal_id") or "") != offer_id:
                continue
            ok_sig, why_sig = identity.verify_record_in_repo(root, rec)
            signer = str(rec.get("signer_pub_hex") or "")
            ours = bool(signer and (signer == root_hex or signer in chain))
            rid = str(rec.get("deal_id") or rec.get("record_id") or "")
            ts = _outside_timestamp_for_record(root, rid)
            matches.append({
                "source": "deal_record",
                "record_type": rec.get("record_type"),
                "deal_id": rid,
                "ledger": rel,
                "offer_sha256": rec.get("offer_sha256") or rec.get("terms_sha256") or "",
                "signed_utc": rec.get("recorded_utc") or rec.get("created_utc") or "",
                "signature_good": bool(ok_sig),
                "signature_note": why_sig,
                "from_us": ours,
                "offer_key_hex": signer,
                "policy_version_signed": rec.get("policy_version", ""),
                "ok": bool(ok_sig and ours),
                **ts,
            })

    ok = any(m.get("ok") for m in matches)
    first_ts = next((m for m in matches if m.get("ok")), matches[0] if matches else {})
    if not sha and matches:
        sha = str(matches[0].get("offer_sha256") or "")
    out: dict[str, Any] = {
        "ok": ok,
        "offer_sha256": sha,
        "matches": matches,
        "policy_version": pol.get("policy_version", ""),
        "policy_sha256": pol.get("policy_sha256", ""),
        "root_key_hex": root_hex,
        "outside_timestamp": first_ts.get("outside_timestamp", "none"),
        "timestamp_note": first_ts.get("timestamp_note", "no outside timestamp"),
    }
    if not matches:
        out["note"] = "no signed offer card or recorded deal matches this exact offer text"
    return out


def _describe_signer(root: Path, signer: str, chain: dict[str, Any], purpose: str = "offers") -> dict[str, Any]:
    is_root = signer == identity.current_key(root)
    cert_purpose = ""
    if not is_root:
        certs = root / identity.CERTIFICATES
        for raw in certs.read_text(encoding="utf-8").splitlines() if certs.exists() else []:
            try:
                c = json.loads(raw)
            except ValueError:
                continue
            if c.get("helper_key_hex") == signer:
                cert_purpose = str(c.get("purpose") or "")
                break
    leads, why = identity.speaks_for_us(root, signer, cert_purpose or purpose)
    ssh = ""
    if signer:
        try:
            ssh = identity.ssh_public_key(signer)
        except Exception:
            ssh = ""
    return {
        "signer_pub_hex": signer,
        "is_root_key": bool(is_root),
        "certificate_purpose": cert_purpose,
        "leads_back_to_root_key": bool(leads),
        "why": why,
        "ssh_public_key": ssh,
        "old_key_replaced_utc": chain.get(signer) if (signer in chain and not is_root) else None,
    }


def who_signed(
    root: Path,
    *,
    deal_id: str | None = None,
    record_id: str | None = None,
    offer_id: str | None = None,
    offer_text: str | None = None,
    offer_sha256: str | None = None,
) -> dict[str, Any]:
    """Which key signed this record or offer, and does it lead back to our root key?"""
    root = Path(root)
    chain, chain_errors = identity.key_chain(root) if (root / "keys" / "deals_ed25519.pub").exists() else ({}, [])
    root_hex = identity.current_key(root) if (root / "keys" / "deals_ed25519.pub").exists() else ""
    rid = str(deal_id or record_id or "").strip()
    out: dict[str, Any] = {"root_key_hex": root_hex, "keys_in_chain": len(chain), "key_chain_errors": chain_errors}

    statement = root / identity.STATEMENT
    if statement.exists():
        try:
            s = json.loads(statement.read_text(encoding="utf-8"))
            out["identity_statement"] = {
                "path": identity.STATEMENT,
                "name": s.get("name"),
                "places": s.get("places", []),
                "public_key_hex": s.get("public_key_hex"),
                "signed_by_this_key": s.get("public_key_hex") in chain and identity._good(
                    str(s.get("public_key_hex") or ""), s.get("sig_ed25519_hex"), identity._message(s)
                ),
            }
        except Exception as exc:
            out["identity_statement"] = {"path": identity.STATEMENT, "error": str(exc)}

    records: list[dict[str, Any]] = []
    if rid:
        for rel in LEDGERS:
            for rec in _read_jsonl(root / rel):
                if rid in (str(rec.get("deal_id") or ""), str(rec.get("record_id") or ""), str(rec.get("comment_id") or "")):
                    ok_sig, why_sig = identity.verify_record_in_repo(root, rec)
                    signer = str(rec.get("signer_pub_hex") or "")
                    desc = _describe_signer(root, signer, chain)
                    records.append({
                        "ledger": rel,
                        "record_type": rec.get("record_type"),
                        "record_id": rec.get("record_id") or rec.get("deal_id") or "",
                        "recorded_utc": rec.get("recorded_utc") or "",
                        "payload_sha256": rec.get("payload_sha256", ""),
                        "policy_version": rec.get("policy_version", ""),
                        "signature_verified": bool(ok_sig),
                        "signature_note": why_sig,
                        **desc,
                        "ok": bool(ok_sig and desc["leads_back_to_root_key"]),
                    })
        out["records"] = records

    offer_answer: dict[str, Any] | None = None
    if offer_id or offer_text or offer_sha256:
        v = verify_offer(root, offer_text=offer_text, offer_sha256=offer_sha256, offer_id=offer_id)
        card_matches = [m for m in v["matches"] if m["source"] == "offer_card"]
        if card_matches:
            m = card_matches[0]
            desc = _describe_signer(root, m.get("offer_key_hex", ""), chain, purpose="offers")
            offer_answer = {
                "offer_id": m.get("offer_id"),
                "path": m.get("path"),
                "offer_sha256": m.get("offer_sha256"),
                "signed_utc": m.get("signed_utc"),
                "offer_text_unchanged": m.get("offer_text_unchanged"),
                "signature_good": m.get("signature_good"),
                "from_us": m.get("from_us"),
                "why": m.get("why"),
                "outside_timestamp": m.get("outside_timestamp"),
                "timestamp_note": m.get("timestamp_note"),
                **desc,
                "ok": bool(m.get("ok")),
            }
        else:
            offer_answer = {"ok": False, "note": "no signed offer card matches this exact offer text", "offer_sha256": v["offer_sha256"]}
        out["offer"] = offer_answer

    if not rid and offer_answer is None:
        raise ValueError("give deal_id / record_id (a signed record) or offer_text / offer_id / offer_sha256 (an offer card)")

    ok = bool((records and any(r["ok"] for r in records)) or (offer_answer is not None and offer_answer.get("ok")))
    if rid and not records:
        out["note"] = f"no signed record found for {rid!r}"
    out["ok"] = bool(ok)
    return out


def verify_identity(
    root: Path,
    *,
    online: bool = False,
    answer_obj: dict[str, Any] | None = None,
    challenge: str = "",
    offer_sha256: str = "",
    fetch: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Does one key belong to our history and to our public places (e.g. the GitHub account)?"""
    root = Path(root)
    res = identity.verify(
        root, answer_obj=answer_obj, challenge=challenge, offer_sha256=offer_sha256,
        online=online, **({"fetch": fetch} if fetch is not None else {}),
    )
    pub = str(res.get("public_key_hex") or "")
    out = dict(res)
    notes: list[str] = []
    statement_path = root / identity.STATEMENT
    places: list[str] = []
    if statement_path.exists():
        try:
            s = json.loads(statement_path.read_text(encoding="utf-8"))
            places = [str(p) for p in s.get("places", [])]
            out["statement"] = {"path": identity.STATEMENT, "present": True, "name": s.get("name"), "places": places}
        except Exception as exc:
            notes.append(f"identity statement unreadable: {exc}")
    else:
        out["statement"] = {"path": identity.STATEMENT, "present": False}
        notes.append("no identity statement published yet (keys/identity_statement.json is missing)")
    github = ""
    for p in places:
        m = re.match(r"https://github\.com/([A-Za-z0-9_.-]+)/?$", p.strip())
        if m:
            github = m.group(1)
            break
    out["github_account"] = github
    out["key_line"] = identity.proof_line(pub) if pub else ""
    if pub:
        try:
            out["ssh_public_key"] = identity.ssh_public_key(pub)
        except Exception:
            out["ssh_public_key"] = ""
    if not res.get("history", {}).get("signed_records"):
        notes.append("no signed records yet: the key has no history to vouch for")
    out["notes"] = notes
    out["ok"] = bool(res.get("ok"))
    return out


def check_donation_deal(
    root: Path,
    *,
    contract: str,
    deal_id: int,
    chain: str = "ethereum",
    offer_sha256: str = "",
    rpc_url: str | None = None,
) -> dict[str, Any]:
    """Read a donation deal from its smart contract on Ethereum and compare it with the offer (read-only)."""
    contract = str(contract or "").strip()
    if not ADDRESS_RX.fullmatch(contract):
        raise ValueError("contract must be an Ethereum address (0x and 40 hex characters)")
    try:
        did = int(deal_id)
    except Exception:
        raise ValueError("deal_id must be a non-negative integer")
    if did < 0 or isinstance(deal_id, bool):
        raise ValueError("deal_id must be a non-negative integer")
    chain_name = eth_anchor.resolve_chain(chain or "ethereum")
    res = donation_deal.read(chain_name, contract, did, rpc_url, str(offer_sha256 or ""))
    res = dict(res)
    res["tool"] = "check_donation_deal"
    res["read_only"] = True
    res["note_read_only"] = "This read only the contract on chain; it never sends a transaction or moves money."
    return res
