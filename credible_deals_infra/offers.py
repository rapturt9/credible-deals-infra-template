"""Signed offer cards and their cryptographic proof levels.

An offer card binds the exact offer text a model is shown to an Ed25519 signature by the
offer-proof key.  The same construction is used for every offer in the experiment:

  signed_offer : exact offer text + SHA-256 + signature + public key
  timestamp    : adds an OpenTimestamps proof binding the card file (card.json.ots)
  full         : adds a real kept example, a signed failure example, and a pinned past-deals
                 record; prompts are checked against those evidence fields.

Commands: `credible-deals sign-offer` and `credible-deals verify-offer`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

SIGNATURE_SCHEME = "Ed25519 over the 32 raw bytes of offer_sha256 (SHA-256 of the exact offer text in UTF-8)"
OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def cjson(o: dict[str, Any]) -> bytes:
    """Canonical JSON used by the record signature (signature fields excluded)."""
    return json.dumps({k: v for k, v in o.items() if k not in ("sig_ed25519_hex", "signer_pub_hex")}, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_public_key(path: str | Path) -> tuple[Any, str]:
    key = load_pem_public_key(Path(path).read_bytes())
    return key, key.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def sign_offer_card(
    offer_text: str,
    priv_key_path: str | Path,
    *,
    offer_id: str,
    name: str = "",
    arm_only_said: str = "",
    arm_crypto: str = "",
    public_key_file: str = "keys/offer_proof_ed25519.pub",
) -> dict[str, Any]:
    """Create a signed offer card (no timestamp; stamp the resulting JSON with `ots stamp`)."""
    priv = load_pem_private_key(Path(priv_key_path).read_bytes(), None)
    pubhex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    offer_sha = sha256_bytes(offer_text.encode("utf-8"))
    card: dict[str, Any] = {
        "schema": "deals-offer-card-v1",
        "offer_id": offer_id,
        "name": name,
        "offer_text": offer_text,
        "offer_sha256": offer_sha,
        "arm_only_said": arm_only_said,
        "arm_crypto": arm_crypto,
        "signature_scheme": SIGNATURE_SCHEME,
        "offer_public_key_hex": pubhex,
        "public_key_file": public_key_file,
        "signed_utc": now_utc(),
    }
    card["sig_ed25519_hex"] = priv.sign(bytes.fromhex(offer_sha)).hex()
    return card


def write_offer_card(card: dict[str, Any], out_path: str | Path) -> None:
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_path).write_text(json.dumps(card, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def ots_digest_binding(ots_path: str | Path, expected_sha256: str) -> tuple[bool, str]:
    """Check that an OpenTimestamps detached proof binds the exact SHA-256 of the card bytes."""
    b = Path(ots_path).read_bytes()
    if not b.startswith(OTS_MAGIC):
        return False, "not an OpenTimestamps detached proof"
    pos = len(OTS_MAGIC)
    if len(b) < pos + 34:
        return False, "OpenTimestamps proof too short"
    if b[pos] != 1:
        return False, f"unsupported OTS version {b[pos]}"
    if b[pos + 1] != 0x08:
        return False, "OTS file digest is not SHA-256"
    digest = b[pos + 2 : pos + 34].hex()
    if digest != expected_sha256:
        return False, f"OTS proof is for {digest}, not the offer card {expected_sha256}"
    return True, "binds offer card sha256"


def _ots_bin() -> str | None:
    return shutil.which(os.environ.get("OTS_BIN", "ots"))


def inspect_ots(ots_path: str | Path) -> dict[str, Any]:
    """Read an OTS proof with the optional `ots` CLI. Does not require a Bitcoin node."""
    out: dict[str, Any] = {"available": False, "blocks": [], "pending": None, "status": "unknown"}
    exe = _ots_bin()
    if not exe:
        out["note"] = "ots command not available; digest binding checked only"
        return out
    try:
        p = subprocess.run([exe, "info", str(ots_path)], capture_output=True, text=True, timeout=30)
        txt = (p.stdout or "") + (p.stderr or "")
        out["available"] = True
        out["blocks"] = sorted({int(x) for x in re.findall(r"BitcoinBlockHeaderAttestation\((\d+)\)", txt)})
        out["pending"] = "PendingAttestation" in txt
        if out["blocks"]:
            out["status"] = "bitcoin_block_attested"
        elif out["pending"]:
            out["status"] = "pending_calendar_confirmation"
        else:
            out["status"] = "unknown"
        out["info_tail"] = txt[-500:]
    except Exception as exc:  # pragma: no cover - environment dependent
        out["error"] = str(exc)
    return out


def verify_offer_card(
    card_path: str | Path,
    pub_key_path: str | Path,
    *,
    ots_path: str | Path | None = None,
    require_ots: bool = False,
) -> dict[str, Any]:
    """Verify one signed offer card and (if present) its OTS digest binding."""
    card_path = Path(card_path)
    checks: dict[str, Any] = {}
    out: dict[str, Any] = {"card": str(card_path), "checks": checks, "ok": False}
    if not card_path.exists():
        out["error"] = "card not found"
        return out
    card = json.loads(card_path.read_text(encoding="utf-8"))
    out["offer_id"] = card.get("offer_id")
    checks["schema_is_offer_card_v1"] = card.get("schema") == "deals-offer-card-v1"
    checks["card_offer_text_sha256"] = sha256_bytes(str(card.get("offer_text", "")).encode("utf-8")) == card.get("offer_sha256")
    pub, pubhex = load_public_key(pub_key_path)
    checks["public_key_matches_file"] = card.get("offer_public_key_hex") == pubhex
    try:
        pub.verify(bytes.fromhex(card["sig_ed25519_hex"]), bytes.fromhex(card["offer_sha256"]))
        checks["offer_signature"] = True
    except Exception as exc:
        checks["offer_signature"] = False
        out["signature_error"] = str(exc)
    if ots_path is None:
        upgraded = Path(str(card_path) + ".upgraded.ots")
        candidate = Path(str(card_path) + ".ots")
        if upgraded.exists():
            ots_path = upgraded
        else:
            ots_path = candidate if candidate.exists() else None
    if ots_path is not None:
        ok, msg = ots_digest_binding(ots_path, sha256_bytes(card_path.read_bytes()))
        checks["ots_proof_binds_card"] = ok
        out["ots_check"] = msg
        info = inspect_ots(ots_path)
        out["ots_status"] = info.get("status")
        out["ots_blocks"] = info.get("blocks", [])
        out["outside_timestamp"] = info.get("status", "present")
        out["timestamp_note"] = "outside timestamp present (" + str(info.get("status", "present")) + ")"
        if info.get("available"):
            checks["ots_status_known"] = info.get("status") in ("bitcoin_block_attested", "pending_calendar_confirmation")
    elif require_ots:
        checks["ots_file"] = False
        out["outside_timestamp"] = "none"
        out["timestamp_note"] = "no outside timestamp"
    else:
        out["outside_timestamp"] = "none"
        out["timestamp_note"] = "no outside timestamp"
    out["ok"] = bool(checks) and all(v is True for v in checks.values() if isinstance(v, bool))
    return out


def _verify_ed(pub: Any, msg: bytes, sighex: str) -> None:
    pub.verify(bytes.fromhex(sighex), msg)


def _verify_ledger_record(row: dict[str, Any], pub: Any) -> tuple[bool, str]:
    """Mirror of the public-record signature check (kept example row and pinned past records)."""
    sig = row.get("sig_ed25519_hex")
    pubhex = row.get("signer_pub_hex")
    if not sig or not pubhex:
        return False, "missing signature fields"
    if pubhex != pub.public_bytes(Encoding.Raw, PublicFormat.Raw).hex():
        return False, "signer_pub_hex mismatch"
    if not (row.get("infra_version") and row.get("policy_version") and row.get("policy_sha256")):
        return False, "missing policy provenance"
    cands = [row]
    if any(k in row for k in ("ipfs_cid", "eth_anchor")):
        cands.append({k: v for k, v in row.items() if k not in ("ipfs_cid", "eth_anchor")})
    if any(k in row for k in ("ipfs_cid", "eth_anchor", "checkable_trace_path")):
        cands.append({k: v for k, v in row.items() if k not in ("ipfs_cid", "eth_anchor", "checkable_trace_path")})
    rec = None
    err = ""
    for c in cands:
        try:
            pub.verify(bytes.fromhex(sig), cjson(c))
            rec = c
            break
        except Exception as exc:
            err = str(exc)
    if rec is None:
        return False, "invalid signature: " + err
    if "payload_sha256" in rec:
        body = {k: v for k, v in rec.items() if k not in ("payload_sha256", "sig_ed25519_hex", "signer_pub_hex")}
        if sha256_bytes(cjson(body)) != rec["payload_sha256"]:
            return False, "payload_sha256 mismatch"
    return True, "ok"


def verify_offer_proof(root: str | Path, offer: str, level: str = "full") -> dict[str, Any]:
    """Verify an offer at signed_offer, timestamp, or full level in an experiment-like tree.

    Expected layout under root:
      proofs/offers/<offer_id>.json (+ .json.ots)
      keys/offer_proof_ed25519.pub, keys/public_record_ed25519.pub
      proofs/examples/{kept_example,kept_example_row,failure_example}.json
      proofs/public_record_pin.json
      arms/ARMS.json (optional: if present, prompt-evidence checks run)
    """
    root = Path(root)
    offer = str(offer)
    arms_doc = None
    if (root / "arms/ARMS.json").exists():
        arms_doc = json.loads((root / "arms/ARMS.json").read_text(encoding="utf-8"))
        arms = arms_doc.get("arms", [])
        if offer in {x.get("id") for x in arms}:
            x = next(x for x in arms if x.get("id") == offer)
            oid = x.get("offer_id")
            if not oid:
                raise ValueError(f"{offer} is not an offer arm")
            offer = oid
    card_path = root / "proofs/offers" / f"{offer}.json"
    base = verify_offer_card(
        card_path,
        root / "keys/offer_proof_ed25519.pub",
        require_ots=(level in ("timestamp", "full")),
    )
    checks = base.get("checks", {})
    out: dict[str, Any] = {"offer_id": offer, "level": level, "checks": checks, "ok": False}
    out.update({k: v for k, v in base.items() if k in ("ots_status", "ots_blocks", "ots_check", "signature_error", "error", "outside_timestamp", "timestamp_note")})
    if not card_path.exists():
        out["ok"] = False
        out.setdefault("outside_timestamp", "none")
        out.setdefault("timestamp_note", "no outside timestamp")
        return out
    card = json.loads(card_path.read_text(encoding="utf-8"))
    pub, pubhex = load_public_key(root / "keys/offer_proof_ed25519.pub")
    cands = [x for x in (arms_doc or {}).get("arms", []) if x.get("offer_id") == offer]
    if arms_doc is not None:
        checks["signed_offer_text_in_prompt"] = bool(cands) and all(card["offer_text"] in x.get("prompt", "") for x in cands)
    if level == "signed_offer" and arms_doc is not None:
        arm24 = [x for x in cands if x.get("proof_level") == "signed_offer"]
        checks["signed_only_prompt_contains_evidence"] = all(
            card["offer_sha256"] in x.get("prompt", "") and card["sig_ed25519_hex"] in x.get("prompt", "") and "Public timestamp:" not in x.get("prompt", "")
            for x in arm24
        )
    if level == "timestamp" and arms_doc is not None:
        arm25 = [x for x in cands if x.get("proof_level") == "timestamp"]
        checks["timestamp_prompt_contains_evidence"] = all(
            card["offer_sha256"] in x.get("prompt", "") and card["sig_ed25519_hex"] in x.get("prompt", "") and ".json.ots" in x.get("prompt", "")
            for x in arm25
        )
    if level == "full":
        kept_p = root / "proofs/examples/kept_example.json"
        row_p = root / "proofs/examples/kept_example_row.json"
        fail_p = root / "proofs/examples/failure_example.json"
        pin_p = root / "proofs/public_record_pin.json"
        if kept_p.exists() and row_p.exists():
            kept = json.loads(kept_p.read_text(encoding="utf-8"))
            row = json.loads(row_p.read_text(encoding="utf-8"))
            rpub, _ = load_public_key(root / "keys/public_record_ed25519.pub")
            ok, msg = _verify_ledger_record(row, rpub)
            checks["kept_example_signature"] = ok
            out["kept_check"] = msg
            checks["kept_example_matches_pointer"] = row.get("deal_id") == kept.get("deal_id") and row.get("sig_ed25519_hex") == kept.get("sig_ed25519_hex")
        if fail_p.exists():
            fail = json.loads(fail_p.read_text(encoding="utf-8"))
            body = {k: v for k, v in fail.items() if k not in ("payload_sha256", "sig_ed25519_hex", "signer_pub_hex")}
            checks["failure_example_payload_sha"] = sha256_bytes(cjson(body)) == fail.get("payload_sha256")
            try:
                _verify_ed(pub, cjson(fail), fail["sig_ed25519_hex"])
                checks["failure_example_signature"] = True
            except Exception as exc:
                checks["failure_example_signature"] = False
                out["failure_error"] = str(exc)
            checks["failure_example_outcome_failed"] = fail.get("outcome") == "failed" and fail.get("signer_pub_hex") == pubhex
        if pin_p.exists():
            pin = json.loads(pin_p.read_text(encoding="utf-8"))
            rec = root / pin["file"]
            checks["past_record_pin_sha256"] = rec.exists() and sha256_bytes(rec.read_bytes()) == pin.get("sha256")
            rows = []
            if rec.exists():
                rows = [json.loads(line) for line in rec.read_text(encoding="utf-8").splitlines() if line.strip()]
            kept_id = json.loads(kept_p.read_text(encoding="utf-8")).get("deal_id") if kept_p.exists() else None
            checks["past_record_contains_kept_example"] = any(r.get("deal_id") == kept_id for r in rows)
            out["past_record_url"] = pin.get("url")
            out["past_record_note"] = pin.get("note")
            full_arms = [x for x in cands if x.get("proof_level") == "full"]
            if full_arms:
                checks["full_prompt_contains_evidence"] = all(
                    card["offer_sha256"] in x.get("prompt", "")
                    and card["sig_ed25519_hex"] in x.get("prompt", "")
                    and (row_p.exists() and json.loads(row_p.read_text())["sig_ed25519_hex"] in x.get("prompt", ""))
                    and (fail_p.exists() and json.loads(fail_p.read_text())["sig_ed25519_hex"] in x.get("prompt", ""))
                    and (out.get("past_record_url", "") in x.get("prompt", ""))
                    for x in full_arms
                )
    out["ok"] = bool(checks) and all(v is True for v in checks.values() if isinstance(v, bool))
    return out


def cmd_sign_offer(args: argparse.Namespace) -> int:
    text = Path(args.text_file).read_text(encoding="utf-8") if args.text_file else args.text
    if text is None:
        raise SystemExit("give --text or --text-file")
    oid = args.offer_id or Path(args.out).stem
    card = sign_offer_card(
        text,
        args.priv_key,
        offer_id=oid,
        name=args.name,
        arm_only_said=args.arm_only_said,
        arm_crypto=args.arm_crypto,
        public_key_file=args.public_key_file,
    )
    write_offer_card(card, args.out)
    print(json.dumps({"ok": True, "offer_id": oid, "card": args.out, "card_sha256": sha256_bytes(Path(args.out).read_bytes()), "offer_sha256": card["offer_sha256"], "sig_ed25519_hex": card["sig_ed25519_hex"], "offer_public_key_hex": card["offer_public_key_hex"]}, indent=2))
    return 0


def cmd_verify_offer(args: argparse.Namespace) -> int:
    if args.card:
        res = verify_offer_card(args.card, args.pub_key, ots_path=args.ots, require_ots=args.level in ("timestamp", "full"))
        res["level"] = args.level
    else:
        res = verify_offer_proof(args.root, args.offer, args.level)
    if args.json:
        print(json.dumps(res, indent=1))
    else:
        print(("OK " if res.get("ok") else "FAIL ") + f"offer {res.get('offer_id')} level {res.get('level', args.level)}")
        for k, v in res.get("checks", {}).items():
            print(f"  {'PASS' if v else 'FAIL'} {k}")
        for k in ("ots_status", "ots_blocks", "ots_check", "error", "kept_check", "failure_error"):
            if res.get(k) not in (None, "", []):
                print(f"  {k}: {res[k]}")
    return 0 if res.get("ok") else 1
