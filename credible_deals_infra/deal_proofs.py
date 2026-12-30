"""Extra proofs for a deal, added by choice and possibly later.

Recording a deal writes only the signed record and the readable page. Extra proofs are added with
`save_proof(deal_id, kinds)` (CLI: `credible-deals save-proof`), also for an older deal.

kinds
    timestamps     OpenTimestamps (Bitcoin) + Sigstore Rekor + FreeTSA (zero cost public logs)
    ipfs           deterministic IPFS CIDv1 copy of the record (local file; keeping it does not host it)
    ethereum       Ethereum calldata anchor (needs our anchor wallet in DEALS_ANCHOR_PRIVKEY; costs money)
    tee            a nonce-bound TEE attestation (honest software fallback when no hardware TEE is present)
    live_answer    a fresh signed answer to the caller's own random text (needs `live_text`)
    evidence_file  a file or text kept under its SHA-256 in proofs/evidence/<deal_id>/

A proof made later says so. Every entry in `proofs/deals/<deal_id>.json` records `added_utc` and
`added_later`; the true time of a timestamp is the moment the outside service wrote the hash down,
never earlier than `added_utc`. Old manifest entries are kept, never removed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from credible_deals_infra import deals, eth_anchor, free_anchors, live, mirrors, tee_gcp

KINDS = ("timestamps", "ipfs", "ethereum", "tee", "live_answer", "evidence_file")
MANIFEST_DIR = "proofs/deals"
SCHEMA = "credible-deals-proof-manifest-v1"
MANIFEST_NOTE = (
    "Proofs are added by choice and can be added later. Each entry says when it was added "
    "(added_utc) and whether that was after the record was signed (added_later). The true time of a "
    "timestamp is when the outside service wrote the hash down; it is never earlier than added_utc."
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_id(raw: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", str(raw or "").strip()).strip("._-")
    return s[:96] or "deal"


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


def _is_later(now_utc: str, earlier_utc: str) -> bool:
    try:
        a = datetime.fromisoformat(now_utc)
        b = datetime.fromisoformat(str(earlier_utc))
        if a.tzinfo is None:
            a = a.replace(tzinfo=timezone.utc)
        if b.tzinfo is None:
            b = b.replace(tzinfo=timezone.utc)
        return a > b
    except Exception:
        return True


def manifest_rel(deal_id: str) -> str:
    return f"{MANIFEST_DIR}/{_safe_id(deal_id)}.json"


def manifest_path(repo_root: Path, deal_id: str) -> Path:
    return Path(repo_root) / manifest_rel(deal_id)


def load_manifest(repo_root: Path, deal_id: str) -> dict[str, Any] | None:
    p = manifest_path(repo_root, deal_id)
    if not p.exists():
        return None
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else None
    except ValueError:
        return None


def _latest_record(root: Path, summary: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """The newest signed row of this deal (its hash chain links back to the first row)."""
    steps = summary.get("steps") or []
    if not steps:
        return {}, ""
    st = steps[-1]
    rows = _read_jsonl(root / st["ledger"])
    idx = int(st.get("line") or 0) - 1
    if 0 <= idx < len(rows):
        return rows[idx], str(st["ledger"])
    return {}, str(st.get("ledger") or "")


def normalize_kinds(kinds: Any) -> list[str]:
    if isinstance(kinds, str):
        parts = [k.strip() for k in re.split(r"[,\s]+", kinds) if k.strip()]
    elif isinstance(kinds, (list, tuple, set)):
        parts = [str(k).strip() for k in kinds if str(k).strip()]
    else:
        parts = []
    seen: list[str] = []
    for k in parts:
        if k not in seen:
            seen.append(k)
    return seen


def save_proof(
    repo_root: Path,
    deal_id: str,
    kinds: Any,
    *,
    priv_key_path: Path | None = None,
    evidence_file: str | None = None,
    evidence_text: str | None = None,
    live_text: str | None = None,
    eth_chain: str = "ethereum",
    rpc_url: str | None = None,
    allow_outside_evidence_path: bool = False,
) -> dict[str, Any]:
    """Add proofs for a deal (also an older one). Writes only under proofs/ plus the deal page."""
    root = Path(repo_root)
    did = str(deal_id or "").strip()
    if not did:
        raise deals.DealError("INVALID_DEAL_ID", "deal_id is required")
    want = normalize_kinds(kinds)
    if not want:
        raise deals.DealError("NO_PROOF_KINDS", f"kinds is required; choose from {', '.join(KINDS)}")
    bad = [k for k in want if k not in KINDS]
    if bad:
        raise deals.DealError("INVALID_PROOF_KIND", f"unknown proof kind(s) {bad}; choose from {', '.join(KINDS)}")
    summary = deals.deal_summary(root, did)
    if summary is None:
        raise deals.DealError("UNKNOWN_DEAL", f"No deal row for deal_id {did!r}: record the deal first.")
    rec, _rel = _latest_record(root, summary)
    if not rec or not rec.get("payload_sha256"):
        raise deals.DealError("NO_SIGNED_ROW", f"Deal {did!r} has no signed row to prove.")
    safe = _safe_id(did)
    env = mirrors.build_public_safe_envelope(rec)
    env_bytes = mirrors.canonical_envelope_bytes(env)
    digest = hashlib.sha256(env_bytes).hexdigest()
    signed_utc = str(rec.get("recorded_utc") or "")
    priv = Path(priv_key_path) if priv_key_path else ledger_default_key()
    now = _now()
    later = _is_later(now, signed_utc)

    doc = load_manifest(root, did) or {
        "schema": SCHEMA,
        "deal_id": did,
        "record_sha256": rec["payload_sha256"],
        "record_signed_utc": signed_utc,
        "proofs": {},
        "earlier": [],
        "note": MANIFEST_NOTE,
    }
    doc.setdefault("schema", SCHEMA)
    doc.setdefault("proofs", {})
    doc.setdefault("earlier", [])
    doc["deal_id"] = did
    doc["record_sha256"] = rec["payload_sha256"]
    doc["record_signed_utc"] = signed_utc
    doc["note"] = MANIFEST_NOTE
    doc["updated_utc"] = now

    def _rel(p: Path) -> str:
        try:
            return p.resolve().relative_to(root.resolve()).as_posix()
        except Exception:
            return str(p)

    results: dict[str, Any] = {}
    for kind in want:
        entry: dict[str, Any] = {
            "kind": kind,
            "added_utc": now,
            "added_later": bool(later),
            "record_signed_utc": signed_utc,
            "record_sha256": rec["payload_sha256"],
            "files": [],
        }
        try:
            if kind == "timestamps":
                priv_obj = None
                if priv and Path(priv).exists():
                    from credible_deals_infra import ledger as _ledger
                    priv_obj = _ledger.load_private_key(Path(priv))
                fa = free_anchors.anchor_all_free(
                    env_bytes, priv_key=priv_obj, out_dir=root / "proofs" / "anchors", anchor_id=safe,
                )
                files = []
                for suffix in (".anchor.json", ".ots", ".tsr"):
                    p = root / "proofs" / "anchors" / f"{safe}{suffix}"
                    if p.exists():
                        files.append(_rel(p))
                entry.update({
                    "ok": bool(fa.get("ok")),
                    "envelope_sha256": digest,
                    "anchors": sorted((fa.get("anchors") or {}).keys()),
                    "errors": fa.get("errors") or {},
                    "files": files,
                    "note": "true time is each timestamp service's own time; never earlier than added_utc",
                })
            elif kind == "ipfs":
                ipfs = mirrors.compute_ipfs_mirror(env, out_dir=root / "proofs" / "ipfs")
                blob = root / "proofs" / "ipfs" / f"{ipfs['cid']}.json"
                entry.update({
                    "ok": True,
                    "cid": ipfs["cid"],
                    "envelope_sha256": ipfs.get("sha256", digest),
                    "gateway_urls": ipfs.get("gateway_urls", []),
                    "files": [_rel(blob)] if blob.exists() else [],
                    "note": "a local copy of the record with its CIDv1; keeping the file does not promise an IPFS node hosts it",
                })
            elif kind == "ethereum":
                eth_pk = os.environ.get("DEALS_ANCHOR_PRIVKEY") or os.environ.get("DEALS_PAYOUT_WALLET_PRIVKEY") or ""
                if not eth_pk:
                    entry.update({"ok": False, "error": "no anchor wallet configured (DEALS_ANCHOR_PRIVKEY); nothing sent"})
                else:
                    chain = eth_anchor.resolve_chain(eth_chain or "ethereum")
                    ea = eth_anchor.anchor_digest_onchain(
                        chain=chain, kind="deal", digest_hex=rec["payload_sha256"],
                        private_key_hex=eth_pk, ref=did, rpc_url=rpc_url,
                    )
                    entry.update({"ok": True, "chain": chain, "tx_hash": ea.get("tx_hash"), "explorer_url": ea.get("explorer_url"),
                                  "note": "this transaction was sent when the proof was added (added_utc), not when the deal was signed"})
            elif kind == "tee":
                nonce = f"deal:{did}:{digest[:24]}"
                att = tee_gcp.request_tee_attestation(
                    nonce=nonce, repo_root=root, payload_sha256=digest, priv_key_path=priv,
                )
                tp = root / "proofs" / "tee" / f"{safe}__{digest[:12]}.json"
                tp.parent.mkdir(parents=True, exist_ok=True)
                tp.write_text(json.dumps(att, indent=1, sort_keys=True) + "\n", encoding="utf-8")
                entry.update({
                    "ok": True,
                    "mode": att.get("mode"),
                    "hardware_tee": bool(att.get("hardware_tee")),
                    "files": [_rel(tp)],
                    "note": "hardware TEE" if att.get("hardware_tee") else "honest software fallback (not hardware)",
                })
            elif kind == "live_answer":
                if not live_text:
                    entry.update({"ok": False, "error": "live_answer needs fresh text from the caller (live_text); nothing written"})
                elif not priv or not Path(priv).exists():
                    entry.update({"ok": False, "error": "live_answer needs our private key; nothing written"})
                else:
                    ans = live.answer(
                        root, Path(priv), str(live_text),
                        offer_sha256=str(rec.get("offer_sha256") or rec.get("terms_sha256") or ""),
                        model=str(rec.get("model") or ""), push=False, timestamps=False,
                    )
                    entry.update({
                        "ok": True,
                        "record_id": ans["answer"].get("record_id"),
                        "challenge_sha256": deals.sha256_text(str(live_text)),
                        "files": [live.FILE],
                        "note": "the answer is signed now (added_utc), not when the deal was signed",
                    })
            elif kind == "evidence_file":
                name = ""
                if evidence_text is not None:
                    data = str(evidence_text).encode("utf-8")
                    name = "text"
                elif evidence_file:
                    src = Path(evidence_file)
                    if not src.is_absolute():
                        src = root / src
                    src = src.resolve()
                    inside = root.resolve() in src.parents
                    if not inside and not allow_outside_evidence_path:
                        entry.update({"ok": False, "error": "evidence_file must be inside the repository; send evidence_text instead"})
                        results[kind] = entry
                        continue
                    if not src.is_file():
                        entry.update({"ok": False, "error": f"evidence file not found: {src.name}"})
                        results[kind] = entry
                        continue
                    data = src.read_bytes()
                    name = src.name
                else:
                    entry.update({"ok": False, "error": "evidence_file needs evidence_file (a path) or evidence_text"})
                    results[kind] = entry
                    continue
                sha = hashlib.sha256(data).hexdigest()
                ext = Path(name).suffix[:12] if name and name != "text" else ".txt"
                if not re.fullmatch(r"\.[A-Za-z0-9._-]+", ext):
                    ext = ".bin"
                dest = root / "proofs" / "evidence" / safe / f"{sha}{ext}"
                dest.parent.mkdir(parents=True, exist_ok=True)
                if not dest.exists():
                    dest.write_bytes(data)
                entry.update({
                    "ok": True,
                    "sha256": sha,
                    "bytes": len(data),
                    "source": name,
                    "files": [_rel(dest)],
                    "note": "kept under its SHA-256 when the proof was added (added_utc)",
                })
        except Exception as exc:  # honest failure: nothing is claimed that was not written
            entry.update({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        if kind in doc["proofs"]:
            doc["earlier"].append({"replaced_utc": now, "kind": kind, "entry": doc["proofs"][kind]})
        doc["proofs"][kind] = entry
        results[kind] = entry

    mp = manifest_path(root, did)
    mp.parent.mkdir(parents=True, exist_ok=True)
    mp.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    page = deals.render_deal_page(root, did)
    ok = all(bool(results[k].get("ok")) for k in want)
    return {
        "ok": ok,
        "deal_id": did,
        "manifest_path": _rel(mp),
        "record_sha256": rec["payload_sha256"],
        "added_utc": now,
        "added_later": bool(later),
        "proofs": results,
        "deal_page": _rel(page) if page else "",
        "note": MANIFEST_NOTE,
    }


def ledger_default_key() -> Path | None:
    from credible_deals_infra import ledger

    p = ledger.default_priv_key_path()
    return p if p.exists() else None


def verify_proof_manifests(repo_root: Path) -> tuple[list[str], dict[str, Any]]:
    """Check proofs/deals/*.json: the deal exists, files exist, hashes match what the manifest says."""
    root = Path(repo_root)
    errors: list[str] = []
    mdir = root / MANIFEST_DIR
    manifests = sorted(mdir.glob("*.json")) if mdir.is_dir() else []
    for mp in manifests:
        rel = mp.relative_to(root).as_posix()
        try:
            doc = json.loads(mp.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"{rel}: unreadable ({exc})")
            continue
        if doc.get("schema") != SCHEMA:
            errors.append(f"{rel}: unexpected schema {doc.get('schema')!r}")
        did = str(doc.get("deal_id") or "")
        summary = deals.deal_summary(root, did) if did else None
        if summary is None:
            errors.append(f"{rel}: deal {did!r} does not exist in the ledger")
            continue
        row_shas = {str(s.get("payload_sha256") or "") for s in summary.get("steps", [])}
        rec_sha = str(doc.get("record_sha256") or "")
        if rec_sha not in row_shas:
            errors.append(f"{rel}: record_sha256 {rec_sha[:12]}... is not a signed row of deal {did!r}")
        for kind, e in sorted((doc.get("proofs") or {}).items()):
            if not isinstance(e, dict):
                continue
            if e.get("ok") is False:
                continue  # an honest failure writes no proof file
            files = e.get("files") or []
            for f in files:
                p = root / str(f)
                if not p.exists():
                    errors.append(f"{rel}: {kind}: file {f} is missing")
                    continue
                if kind == "evidence_file" and e.get("sha256"):
                    got = hashlib.sha256(p.read_bytes()).hexdigest()
                    if got != e["sha256"]:
                        errors.append(f"{rel}: {kind}: {f} sha256 {got[:12]}... != manifest {str(e['sha256'])[:12]}...")
                if kind == "ipfs" and e.get("cid"):
                    got = hashlib.sha256(p.read_bytes()).hexdigest()
                    if e.get("envelope_sha256") and got != e["envelope_sha256"]:
                        errors.append(f"{rel}: {kind}: {f} sha256 does not match the envelope hash in the manifest")
                if kind == "tee":
                    try:
                        att = json.loads(p.read_text(encoding="utf-8"))
                        if att.get("record_type") != "tee_attestation":
                            errors.append(f"{rel}: {kind}: {f} is not a tee_attestation record")
                    except Exception as exc:
                        errors.append(f"{rel}: {kind}: {f} unreadable ({exc})")
            if kind == "ipfs" and e.get("cid"):
                p = root / "proofs" / "ipfs" / f"{e['cid']}.json"
                if not p.exists():
                    errors.append(f"{rel}: {kind}: proofs/ipfs/{e['cid']}.json is missing")
            if kind == "timestamps" and e.get("ok"):
                if not (root / "proofs" / "anchors" / f"{_safe_id(did)}.anchor.json").exists():
                    errors.append(f"{rel}: {kind}: proofs/anchors/{_safe_id(did)}.anchor.json is missing")
    info = {"ok": len(errors) == 0, "manifests": len(manifests), "errors": errors}
    return errors, info
