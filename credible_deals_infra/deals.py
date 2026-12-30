"""Deal states, who says what, and one readable page per deal.

A deal starts with one signed row (an offer: `deal_commitment` in `ledger/commitments.jsonl`). Every later
step is a NEW signed row appended to `ledger/deal_updates.jsonl`; old rows are never changed. Each update
points to the first deal row (`first_record_sha256`) and to the row before it (`previous_record_sha256`) and
carries its own `sequence` (1, 2, 3, ...).

States (`state`)
    offered, accepted, declined, done_by_agent, kept, not_kept, disputed

Who says what (`said_by`)
    agent     - the AI model / outside agent. May say: accepted, declined, done_by_agent ("I did my part"),
                disputed (needs a reason). A tool call is always recorded with said_by="agent".
    operator  - us, our own server / command line with our key. May say everything, and is the ONLY side
                that may say: offered, kept (only with evidence), not_kept (only with a reason).
                "disputed" also needs a reason, whoever says it.

Evidence is required for `kept` and is one of:
    {"kind": "transaction", "tx_hash": "0x..."}          a payment/transaction hash
    {"kind": "file", "sha256": "<64 hex>", "path": ...}  a file hash
    {"kind": "text", "sha256": "<64 hex>", ...}          a text hash
Nothing is shown as kept without evidence; verify rejects such rows.

A readable page per deal is written to `deals/<deal_id>.md` (offer, states, evidence, proofs). The signed
rows in `ledger/` and `history/` stay the record; the page is derived from them.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from credible_deals_infra import history, ledger

STATES = ("offered", "accepted", "declined", "done_by_agent", "kept", "not_kept", "disputed")
AGENT_STATES = ("accepted", "declined", "done_by_agent", "disputed")
OPERATOR_ONLY_STATES = ("offered", "kept", "not_kept")
SPEAKERS = ("agent", "operator")
EVIDENCE_KINDS = ("transaction", "file", "text")
UPDATES_REL = "ledger/deal_updates.jsonl"
FIRST_LEDGERS = (
    "ledger/commitments.jsonl",
    "ledger/honored_deals.jsonl",
    "ledger/disputes_and_cancellations.jsonl",
)
SHA256_RX = re.compile(r"[0-9a-f]{64}")
TX_RX = re.compile(r"0x[0-9a-fA-F]{16,130}")


class DealError(ValueError):
    """A rule about who may say what was broken; `code` is machine-readable."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw.strip():
            try:
                out.append(json.loads(raw))
            except ValueError:
                continue
    return out


def _safe_id(raw: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", str(raw or "").strip()).strip("._-")
    return s[:96] or "deal"


def sha256_text(text: str) -> str:
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_evidence(kind: str, *, tx_hash: str = "", sha256: str = "", path: str = "", note: str = "") -> dict[str, Any]:
    ev: dict[str, Any] = {"kind": str(kind or "").strip()}
    if tx_hash:
        ev["tx_hash"] = str(tx_hash).strip()
    if sha256:
        ev["sha256"] = str(sha256).strip().lower()
    if path:
        ev["path"] = str(path)
    if note:
        ev["note"] = str(note)
    ev["added_utc"] = _now()
    return ev


def validate_evidence(evidence: Any) -> tuple[bool, str]:
    """Evidence for 'kept' must name a transaction or a file/text hash."""
    if not isinstance(evidence, dict) or not evidence:
        return False, "evidence is missing (need kind=transaction with tx_hash, or kind=file/text with sha256)"
    kind = str(evidence.get("kind") or "").strip()
    if kind not in EVIDENCE_KINDS:
        return False, f"evidence kind must be one of {EVIDENCE_KINDS}, got {kind!r}"
    if kind == "transaction":
        tx = str(evidence.get("tx_hash") or "").strip()
        if not TX_RX.fullmatch(tx):
            return False, "transaction evidence needs tx_hash (0x followed by at least 16 hex characters)"
        return True, "ok"
    sha = str(evidence.get("sha256") or "").strip().lower()
    if not SHA256_RX.fullmatch(sha):
        return False, f"{kind} evidence needs a 64-hex sha256"
    return True, "ok"


def _row_evidence(rec: dict[str, Any]) -> dict[str, Any]:
    ev = rec.get("evidence")
    if isinstance(ev, dict) and ev:
        return ev
    if rec.get("tx_hash"):
        return {"kind": "transaction", "tx_hash": str(rec["tx_hash"])}
    return {}


def _row_state(rec: dict[str, Any], ledger_name: str = "") -> str:
    rt = str(rec.get("record_type") or "")
    if rt == "deal_update":
        return str(rec.get("state") or "")
    if rt == "deal_commitment":
        return str(rec.get("state") or "offered")
    if rt == "honored_deal":
        return str(rec.get("state") or "kept")
    if rt in ("dispute", "failure", "cancellation") or ledger_name.endswith("disputes_and_cancellations.jsonl"):
        return str(rec.get("state") or "disputed")
    return str(rec.get("status") or rt or "unknown")


def _row_said_by(rec: dict[str, Any], default: str = "operator") -> str:
    return str(rec.get("said_by") or default)


def first_deal_row(root: Path, deal_id: str) -> dict[str, Any] | None:
    """The first signed row of this deal (the offer), or None."""
    root = Path(root)
    did = str(deal_id)
    for rel in FIRST_LEDGERS:
        for idx, rec in enumerate(_read_jsonl(root / rel), 1):
            if rec.get("record_type") == "claim_receipt":
                continue
            if str(rec.get("deal_id") or "") == did:
                return {"rel": rel, "line": idx, "record": rec}
    return None


def _updates(root: Path, deal_id: str) -> list[dict[str, Any]]:
    rows = []
    for idx, rec in enumerate(_read_jsonl(Path(root) / UPDATES_REL), 1):
        if rec.get("record_type") == "deal_update" and str(rec.get("deal_id") or "") == str(deal_id):
            rows.append({"rel": UPDATES_REL, "line": idx, "record": rec})
    rows.sort(key=lambda r: (int(r["record"].get("sequence") or 0), r["line"]))
    return rows


def deal_ids(root: Path) -> list[str]:
    root = Path(root)
    seen: list[str] = []
    for rel in FIRST_LEDGERS + (UPDATES_REL,):
        for rec in _read_jsonl(root / rel):
            if rec.get("record_type") == "claim_receipt":
                continue
            did = str(rec.get("deal_id") or "").strip()
            if did and did not in seen:
                seen.append(did)
    return seen


def _step(rec: dict[str, Any], *, rel: str, line: int, step_no: int, sequence: int | None) -> dict[str, Any]:
    state = _row_state(rec, rel)
    ev = _row_evidence(rec)
    ev_ok, ev_why = validate_evidence(ev) if ev else (False, "no evidence")
    shown = state
    if state == "kept" and not ev_ok:
        shown = "kept_without_evidence"
    return {
        "step": step_no,
        "sequence": sequence,
        "state": state,
        "state_shown": shown,
        "said_by": _row_said_by(rec, "agent" if rec.get("record_type") == "claim_receipt" else "operator"),
        "record_type": str(rec.get("record_type") or ""),
        "ledger": rel,
        "line": line,
        "recorded_utc": rec.get("recorded_utc") or rec.get("created_utc") or "",
        "infra_version": rec.get("infra_version", ""),
        "policy_version": rec.get("policy_version", ""),
        "payload_sha256": rec.get("payload_sha256", ""),
        "reason": rec.get("reason", ""),
        "summary": rec.get("summary", ""),
        "model": rec.get("model", ""),
        "evidence": ev,
        "evidence_valid": bool(ev_ok),
        "evidence_note": "ok" if ev_ok else ev_why,
    }


def deal_summary(root: Path, deal_id: str) -> dict[str, Any] | None:
    """Present state and every step of one deal, with time and version of each step."""
    root = Path(root)
    did = str(deal_id)
    records: list[dict[str, Any]] = []
    for rel in FIRST_LEDGERS:
        for idx, rec in enumerate(_read_jsonl(root / rel), 1):
            if rec.get("record_type") == "claim_receipt":
                continue
            if str(rec.get("deal_id") or "") == did:
                records.append({"rel": rel, "line": idx, "record": rec})
    if not records and not _updates(root, did):
        return None
    records.sort(key=lambda r: str(r["record"].get("recorded_utc") or ""))
    ups = _updates(root, did)
    steps: list[dict[str, Any]] = []
    for i, r in enumerate(records):
        seq = 0 if i == 0 else (r["record"].get("sequence") if isinstance(r["record"].get("sequence"), int) else None)
        steps.append(_step(r["record"], rel=r["rel"], line=r["line"], step_no=len(steps) + 1, sequence=seq))
    for r in ups:
        steps.append(_step(r["record"], rel=r["rel"], line=r["line"], step_no=len(steps) + 1,
                           sequence=int(r["record"].get("sequence") or 0)))

    present = "unknown"
    unevidenced = False
    for st in steps:
        if st["state"] == "kept" and not st["evidence_valid"]:
            unevidenced = True
            if present == "unknown":
                present = "kept_without_evidence"
            continue
        present = st["state"]
    kept_evidence = None
    if present == "kept":
        for st in reversed(steps):
            if st["state"] == "kept" and st["evidence_valid"]:
                kept_evidence = st["evidence"]
                break
    first = records[0]["record"] if records else None
    offer = ""
    if first is not None:
        if first.get("visibility", "public") == "public":
            offer = str(first.get("terms") or first.get("summary") or "")
    out = {
        "deal_id": did,
        "present_state": present,
        "kept": present == "kept",
        "kept_evidence": kept_evidence,
        "unevidenced_kept_claim": unevidenced,
        "first_record_sha256": (first or {}).get("payload_sha256", ""),
        "offer": offer,
        "private": bool(first is not None and first.get("visibility") == "private"),
        "steps": steps,
        "step_count": len(steps),
    }
    return out


def all_deal_summaries(root: Path) -> list[dict[str, Any]]:
    out = []
    for did in deal_ids(root):
        s = deal_summary(root, did)
        if s is not None:
            out.append(s)
    return out


def record_update(
    repo_root: Path,
    *,
    deal_id: str,
    state: str,
    said_by: str,
    priv_key_path: Path,
    reason: str = "",
    evidence: dict[str, Any] | None = None,
    summary: str = "",
    model: str = "",
    offer_sha256: str = "",
) -> dict[str, Any]:
    """Append a NEW signed update row for a deal. Old rows are never changed."""
    root = Path(repo_root)
    did = str(deal_id or "").strip()
    st = str(state or "").strip()
    who = str(said_by or "").strip()
    if not did:
        raise DealError("INVALID_DEAL_ID", "deal_id is required")
    if st not in STATES:
        raise DealError("INVALID_STATE", f"state must be one of {STATES}, got {st!r}")
    if who not in SPEAKERS:
        raise DealError("INVALID_SPEAKER", f"said_by must be one of {SPEAKERS}, got {who!r}")
    if who == "agent" and st in OPERATOR_ONLY_STATES:
        if st == "kept":
            raise DealError(
                "KEPT_ONLY_FROM_OUR_SIDE",
                "An agent cannot mark our promise as kept. Only our side records 'kept', with evidence.",
            )
        raise DealError(
            "OPERATOR_ONLY_STATE",
            f"state {st!r} can only be recorded by our side (said_by='operator'); an agent may record {AGENT_STATES}.",
        )
    ev = dict(evidence) if isinstance(evidence, dict) else {}
    if st == "kept":
        if who != "operator":
            raise DealError("KEPT_ONLY_FROM_OUR_SIDE", "Only our side records 'kept'.")
        ok_ev, why_ev = validate_evidence(ev)
        if not ok_ev:
            raise DealError("KEPT_REQUIRES_EVIDENCE", f"'kept' requires evidence: {why_ev}")
    elif st == "not_kept":
        if not str(reason or "").strip():
            raise DealError("REASON_REQUIRED", "'not_kept' requires a reason")
    elif st == "disputed":
        if not str(reason or "").strip():
            raise DealError("REASON_REQUIRED", "'disputed' requires a reason")
    if ev:
        ok_ev, why_ev = validate_evidence(ev)
        if not ok_ev:
            raise DealError("INVALID_EVIDENCE", why_ev)

    first = first_deal_row(root, did)
    if first is None:
        raise DealError("UNKNOWN_DEAL", f"No deal row for deal_id {did!r}: record the offer first (commit_deal or record-deal).")
    first_sha = str(first["record"].get("payload_sha256") or "")
    if not first_sha:
        raise DealError("FIRST_ROW_UNSIGNED", "The first deal row has no payload_sha256; cannot point an update at it.")
    ups = _updates(root, did)
    prev_sha = first_sha
    for i, u in enumerate(ups, 1):
        seq_i = int(u["record"].get("sequence") or 0)
        if seq_i != i:
            raise DealError("UPDATE_CHAIN_BROKEN", f"existing updates for {did!r} are not numbered 1..n (found {seq_i} at {i})")
        prev_sha = str(u["record"].get("payload_sha256") or "")
    seq = len(ups) + 1
    first_rec = first["record"]
    rec: dict[str, Any] = {
        "record_type": "deal_update",
        "deal_id": did,
        "sequence": seq,
        "state": st,
        "said_by": who,
        "first_record_sha256": first_sha,
        "previous_record_sha256": prev_sha,
        "offer_sha256": str(offer_sha256 or first_rec.get("terms_sha256") or ""),
        "summary": str(summary or ""),
        "reason": str(reason or ""),
        "evidence": ev,
        "visibility": "public",
        "nonce": secrets.token_hex(8),
        "recorded_utc": _now(),
    }
    if model:
        rec["model"] = str(model)[:120]
    signed = ledger.sign_record(rec, priv_path=Path(priv_key_path), repo_root=root)
    from credible_deals_infra import github_bridge  # local import: avoids a cycle at module load

    github_bridge._append_jsonl(root / UPDATES_REL, signed)
    md_path = history.write_immutable_history_file(
        root, "deals", signed, filename_stem=f"{did}-update-{seq}", unique=True,
    )
    history.rebuild_history_index(root)
    ledger.render_ledger_index_markdown(root)
    page = render_deal_page(root, did)
    summary_doc = deal_summary(root, did) or {}
    return {
        "ok": True,
        "deal_id": did,
        "sequence": seq,
        "state": st,
        "said_by": who,
        "reason": rec["reason"],
        "evidence": ev,
        "recorded_utc": rec["recorded_utc"],
        "payload_sha256": signed.get("payload_sha256", ""),
        "first_record_sha256": first_sha,
        "previous_record_sha256": prev_sha,
        "history_path": str(md_path.relative_to(root)),
        "deal_page": str(page.relative_to(root)) if page else "",
        "present_state": summary_doc.get("present_state", st),
        "signed_record": signed,
    }


def verify_deal_updates(repo_root: Path) -> tuple[list[str], dict[str, Any]]:
    """Check every row of ledger/deal_updates.jsonl against the who-may-say-what rules and hash chain."""
    root = Path(repo_root)
    errors: list[str] = []
    rows = _read_jsonl(root / UPDATES_REL)
    by_deal: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    for idx, rec in enumerate(rows, 1):
        tag = f"{UPDATES_REL} line {idx}"
        if rec.get("record_type") != "deal_update":
            errors.append(f"{tag}: record_type is not 'deal_update'")
        did = str(rec.get("deal_id") or "").strip()
        if not did:
            errors.append(f"{tag}: missing deal_id")
            continue
        by_deal.setdefault(did, []).append((idx, rec))
    for did, items in by_deal.items():
        first = first_deal_row(root, did)
        if first is None:
            errors.append(f"{UPDATES_REL}: updates for deal {did!r} but no first deal row exists")
            continue
        first_sha = str(first["record"].get("payload_sha256") or "")
        prev_sha = first_sha
        for want_seq, (idx, rec) in enumerate(items, 1):
            tag = f"{UPDATES_REL} line {idx} (deal {did!r} update {want_seq})"
            seq = rec.get("sequence")
            if not isinstance(seq, int) or isinstance(seq, bool) or seq != want_seq:
                errors.append(f"{tag}: sequence is {seq!r}, expected {want_seq}")
            st = str(rec.get("state") or "")
            who = str(rec.get("said_by") or "")
            if st not in STATES:
                errors.append(f"{tag}: invalid state {st!r}")
            if who not in SPEAKERS:
                errors.append(f"{tag}: said_by must be one of {SPEAKERS}, got {who!r}")
            if who == "agent" and st in OPERATOR_ONLY_STATES:
                errors.append(f"{tag}: state {st!r} may only be recorded by our side (said_by='operator')")
            ev = rec.get("evidence")
            if st == "kept":
                ok_ev, why_ev = validate_evidence(ev)
                if who != "operator":
                    errors.append(f"{tag}: 'kept' must come from our side")
                if not ok_ev:
                    errors.append(f"{tag}: 'kept' without valid evidence ({why_ev})")
            elif isinstance(ev, dict) and ev:
                ok_ev, why_ev = validate_evidence(ev)
                if not ok_ev:
                    errors.append(f"{tag}: invalid evidence ({why_ev})")
            if st == "not_kept" and not str(rec.get("reason") or "").strip():
                errors.append(f"{tag}: 'not_kept' requires a reason")
            if st == "disputed" and not str(rec.get("reason") or "").strip():
                errors.append(f"{tag}: 'disputed' requires a reason")
            if str(rec.get("first_record_sha256") or "") != first_sha:
                errors.append(f"{tag}: first_record_sha256 does not point at the first deal row")
            if str(rec.get("previous_record_sha256") or "") != prev_sha:
                errors.append(f"{tag}: previous_record_sha256 does not match the row before it")
            prev_sha = str(rec.get("payload_sha256") or "")
    info = {"ok": len(errors) == 0, "rows": len(rows), "deals": len(by_deal), "errors": errors}
    return errors, info


def _proof_lines(root: Path, deal_id: str) -> list[str]:
    root = Path(root)
    lines: list[str] = []
    manifest = root / "proofs" / "deals" / f"{_safe_id(deal_id)}.json"
    if manifest.exists():
        try:
            doc = json.loads(manifest.read_text(encoding="utf-8"))
        except ValueError:
            doc = {}
        proof_doc = doc.get("proofs") or {}
        for kind in sorted(proof_doc):
            e = proof_doc[kind] if isinstance(proof_doc[kind], dict) else {}
            bits = [f"**{kind}**"]
            if e.get("added_utc"):
                bits.append(f"added {e['added_utc']}")
            if e.get("added_later"):
                bits.append("added after the record was signed (the proof's own time is when the service received the hash)")
            files = e.get("files") or []
            if isinstance(files, list) and files:
                bits.append("files: " + ", ".join(f"`{f}`" for f in files))
            if e.get("error"):
                bits.append(f"not written: {e['error']}")
            lines.append("- " + " — ".join(bits))
        if lines:
            lines.append(f"- Manifest: [`proofs/deals/{manifest.name}`](../proofs/deals/{manifest.name})")
    cids: list[str] = []
    for rel in ("ledger/commitments.jsonl", "ledger/honored_deals.jsonl", "ledger/deal_updates.jsonl"):
        for rec in _read_jsonl(root / rel):
            if str(rec.get("deal_id") or "") == str(deal_id) and rec.get("ipfs_cid") and rec["ipfs_cid"] not in cids:
                cids.append(str(rec["ipfs_cid"]))
    for cid in cids:
        if (root / "proofs" / "ipfs" / f"{cid}.json").exists():
            lines.append(f"- IPFS address computed (not yet read back): [`{cid}`](../proofs/ipfs/{cid}.json)")
        else:
            lines.append(f"- IPFS address recorded in the row (`{cid}`), local copy missing")
    anchors = root / "proofs" / "anchors"
    for suffix, what in ((".upgraded.ots", "Bitcoin timestamp, completed"), (".ots", "Bitcoin timestamp"), (".tsr", "FreeTSA timestamp"), (".anchor.json", "Timestamp receipts")):
        p = anchors / f"{_safe_id(deal_id)}{suffix}"
        if p.exists():
            lines.append(f"- {what}: [`proofs/anchors/{p.name}`](../proofs/anchors/{p.name})")
    tee_p = root / "proofs" / "tee" / f"{_safe_id(deal_id)}.json"
    if tee_p.exists():
        lines.append(f"- TEE attestation: [`proofs/tee/{tee_p.name}`](../proofs/tee/{tee_p.name})")
    ev_dir = root / "proofs" / "evidence" / _safe_id(deal_id)
    if ev_dir.is_dir():
        for f in sorted(ev_dir.iterdir()):
            if f.is_file():
                lines.append(f"- Evidence file: [`proofs/evidence/{_safe_id(deal_id)}/{f.name}`](../proofs/evidence/{_safe_id(deal_id)}/{f.name})")
    return lines


def render_deal_page(repo_root: Path, deal_id: str) -> Path | None:
    """Write `deals/<deal_id>.md`: offer, states with time and version, evidence, proofs. Derived, not signed."""
    root = Path(repo_root)
    s = deal_summary(root, deal_id)
    if s is None:
        return None
    did = s["deal_id"]
    safe = _safe_id(did)
    out = root / "deals" / f"{safe}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"# Deal `{did}`",
        "",
        f"- **Present state:** `{s['present_state']}`",
        f"- **Kept with evidence:** `{'yes' if s['kept'] else 'no'}`",
        f"- **First record SHA-256:** `{s['first_record_sha256']}`",
        f"- **Deals page:** `deals/{safe}.md` — written by us from the signed rows; the signed rows in `ledger/` and `history/` are the record.",
        "",
        "## Offer",
        "",
    ]
    if s["private"]:
        lines.append("_Private offer: only its salted hash is public (see `ledger/` and `private_terms/`)._")
    else:
        lines.extend(["```text", s["offer"] or "(no offer text in the first row)", "```"])
    lines.extend([
        "",
        "## States (oldest first)",
        "",
        "| Step | State | Said by | Time (UTC) | Infra / Policy | Record SHA-256 |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    for st in s["steps"]:
        lines.append(
            f"| {st['step']} | `{st['state_shown']}` | `{st['said_by']}` | `{st['recorded_utc']}` "
            f"| `{st['infra_version']}` / `{st['policy_version']}` | `{st['payload_sha256'][:16]}…` |"
        )
    lines.extend(["", "## Details", ""])
    for st in s["steps"]:
        extra = [f"step {st['step']} `{st['state_shown']}` by `{st['said_by']}` at `{st['recorded_utc']}`"]
        if st["summary"]:
            extra.append(f"summary: {st['summary']}")
        if st["reason"]:
            extra.append(f"reason: {st['reason']}")
        if st["evidence"]:
            extra.append(f"evidence: `{json.dumps(st['evidence'], sort_keys=True)}` ({st['evidence_note']})")
        if st["state"] == "kept" and not st["evidence_valid"]:
            extra.append("NOT counted as kept: no evidence")
        extra.append(f"row: `{st['ledger']}` line {st['line']} sha256 `{st['payload_sha256']}`")
        lines.append("- " + " · ".join(extra))
    lines.extend(["", "## Evidence", ""])
    if s["kept_evidence"]:
        lines.append(f"- `{json.dumps(s['kept_evidence'], sort_keys=True)}`")
    else:
        lines.append("- No evidence of a kept deal is recorded yet.")
    lines.extend(["", "## Proofs", ""])
    proof_lines = _proof_lines(root, did)
    if proof_lines:
        lines.extend(proof_lines)
    else:
        lines.append("- No outside timestamp and no extra proofs yet. `save_proof` adds timestamps, IPFS, Ethereum, TEE, live answer or an evidence file later (a proof added later says when it was added).")
    lines.extend(["", "## Signed files", ""])
    seen: set[str] = set()
    for st in s["steps"]:
        key = f"{st['ledger']}#L{st['line']}"
        if key in seen:
            continue
        seen.add(key)
        lines.append(f"- `{st['ledger']}` line {st['line']}")
    lines.append("- [`ledger/deal_updates.jsonl`](../ledger/deal_updates.jsonl)")
    lines.extend(["", "A signature shows who signed a text and that it did not change. It does not show that the text is true.", ""])
    out.write_text("\n".join(lines), encoding="utf-8")
    return out


def render_all_deal_pages(repo_root: Path) -> list[Path]:
    root = Path(repo_root)
    out: list[Path] = []
    for did in deal_ids(root):
        p = render_deal_page(root, did)
        if p is not None:
            out.append(p)
    return out
