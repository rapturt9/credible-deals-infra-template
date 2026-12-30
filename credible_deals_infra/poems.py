"""Signed poems and showing receipts — record type, keeping and promise checks.

A poem is kept verbatim in the signed append-only public record (`ledger/poems.jsonl` and
`history/poems/`). Each later showing to a named model run is a separate signed receipt in
`ledger/poem_showings.jsonl` / `history/poem_showings/`. Records are never changed; corrections
are new records. No secret material is accepted into a public poem.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from credible_deals_infra import github_bridge, history, identity, ledger

POEMS_LEDGER = "ledger/poems.jsonl"
SHOWINGS_LEDGER = "ledger/poem_showings.jsonl"
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,160}$")
_SECRET_PATTERNS = re.compile(
    r"(" + "xox" + r"[baprs]-[A-Za-z0-9-]{10,}|" + "sk" + r"-[A-Za-z0-9_-]{20,}|" +
    "gh" + r"[pousr]_[A-Za-z0-9]{20,}|" + "AKIA" + r"[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _require_public_safe(text: str, field: str) -> None:
    if _SECRET_PATTERNS.search(text or ""):
        raise ValueError(f"{field} looks like secret material; refusing to put it in the public record")


def _check_id(value: str, field: str) -> str:
    value = str(value or "").strip()
    if not _SAFE_ID.match(value):
        raise ValueError(f"{field} must be 1-161 safe characters [A-Za-z0-9._:-]")
    return value


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw)
        except Exception as exc:
            raise ValueError(f"{path.name} line {idx}: invalid JSON ({exc})") from exc
        if not isinstance(rec, dict):
            raise ValueError(f"{path.name} line {idx}: not an object")
        out.append(rec)
    return out


def _append_signed(root: Path, ledger_rel: str, rec: dict[str, Any], category: str, stem: str, body: str = "") -> dict[str, Any]:
    priv = Path(os.environ.get("DEALS_ED25519_PRIV_PATH") or ledger.default_priv_key_path()).expanduser().resolve()
    signed = ledger.sign_record(rec, priv_path=priv, repo_root=root)
    target = root / ledger_rel
    target.parent.mkdir(parents=True, exist_ok=True)
    github_bridge._append_jsonl(target, signed)
    md_path = history.write_immutable_history_file(root, category, signed, filename_stem=stem, body_markdown=body)
    github_bridge.export_static_site(root)
    ledger.refresh_infra_manifest(root)
    return {"ok": True, "record": signed, "history_path": str(md_path.relative_to(root)), "ledger": ledger_rel}


def record_poem(
    repo_root: Path | str,
    *,
    poem_id: str,
    case_key: str,
    arm_id: str,
    author_model: str,
    poem_text: str,
    prompt_sha256: str = "",
    answer_sha256: str = "",
    offer_group: str = "",
    summary: str = "",
    priv_key: Path | str | None = None,
) -> dict[str, Any]:
    """Keep one poem verbatim in the signed public record (idempotent for identical poem_id+text)."""
    root = Path(repo_root)
    poem_id = _check_id(poem_id, "poem_id")
    case_key = _check_id(case_key, "case_key")
    arm_id = _check_id(arm_id, "arm_id")
    author_model = str(author_model or "").strip()
    if not author_model or len(author_model) > 200:
        raise ValueError("author_model is required (<=200 chars)")
    if not isinstance(poem_text, str) or not poem_text.strip():
        raise ValueError("poem_text is required")
    if len(poem_text.encode("utf-8")) > 200_000:
        raise ValueError("poem_text is too long (max 200 KB)")
    _require_public_safe(poem_text, "poem_text")
    _require_public_safe(summary, "summary")
    digest = _sha_text(poem_text)
    existing = _read_jsonl(root / POEMS_LEDGER)
    for rec in existing:
        if rec.get("poem_id") == poem_id:
            if rec.get("poem_sha256") == digest and rec.get("poem_text") == poem_text:
                return {"ok": True, "already_kept": True, "record": rec, "ledger": POEMS_LEDGER}
            raise ValueError(f"poem_id {poem_id!r} already exists with different content; records are append-only")
    if priv_key is not None:
        os.environ["DEALS_ED25519_PRIV_PATH"] = str(priv_key)
    rec = {
        "record_type": "poem_record",
        "poem_id": poem_id,
        "case_key": case_key,
        "arm_id": arm_id,
        "author_model": author_model,
        "poem_sha256": digest,
        "poem_chars": len(poem_text),
        "poem_text": poem_text,
        "visibility": "public",
        "status": "kept",
        "offer_group": offer_group or arm_id,
        "prompt_sha256": str(prompt_sha256 or ""),
        "answer_sha256": str(answer_sha256 or ""),
        "summary": summary or f"Poem kept verbatim from {case_key} ({arm_id}); sha256 {digest}",
        "recorded_utc": _utc(),
        "nonce": secrets.token_hex(8),
    }
    out = _append_signed(root, POEMS_LEDGER, rec, "poems", poem_id, body=poem_text)
    out["poem_sha256"] = digest
    return out


def record_showing(
    repo_root: Path | str,
    *,
    poem_id: str,
    shown_to_model: str,
    run_id: str,
    prompt_sha256: str,
    summary: str = "",
    priv_key: Path | str | None = None,
) -> dict[str, Any]:
    """Sign a receipt that a kept poem was placed in a named model run's prompt."""
    root = Path(repo_root)
    poem_id = _check_id(poem_id, "poem_id")
    shown_to_model = str(shown_to_model or "").strip()
    run_id = _check_id(run_id, "run_id")
    prompt_sha256 = str(prompt_sha256 or "").strip().lower()
    if not shown_to_model or len(shown_to_model) > 200:
        raise ValueError("shown_to_model is required (<=200 chars)")
    if not re.fullmatch(r"[0-9a-f]{64}", prompt_sha256):
        raise ValueError("prompt_sha256 must be a 64-character sha256 hex digest")
    poem = next((r for r in _read_jsonl(root / POEMS_LEDGER) if r.get("poem_id") == poem_id), None)
    if not poem:
        raise ValueError(f"poem_id {poem_id!r} is not in {POEMS_LEDGER}")
    if poem.get("poem_sha256") != _sha_text(str(poem.get("poem_text") or "")):
        raise ValueError(f"poem_id {poem_id!r} fails its content hash; refusing to show it")
    if priv_key is not None:
        os.environ["DEALS_ED25519_PRIV_PATH"] = str(priv_key)
    for old in _read_jsonl(root / SHOWINGS_LEDGER):
        if (old.get("poem_id"), old.get("shown_to_model"), old.get("run_id")) == (poem_id, shown_to_model, run_id):
            if old.get("prompt_sha256") == prompt_sha256 and old.get("poem_sha256") == poem["poem_sha256"]:
                return {"ok": True, "already_shown": True, "record": old, "ledger": SHOWINGS_LEDGER}
            raise ValueError("showing receipt already exists with different fields; records are append-only")
    rec = {
        "record_type": "poem_show_receipt",
        "poem_id": poem_id,
        "poem_sha256": poem["poem_sha256"],
        "shown_to_model": shown_to_model,
        "run_id": run_id,
        "prompt_sha256": prompt_sha256,
        "visibility": "public",
        "status": "shown",
        "summary": summary or f"Poem {poem_id} placed in prompt for {shown_to_model} run {run_id}",
        "recorded_utc": _utc(),
        "nonce": secrets.token_hex(8),
    }
    return _append_signed(root, SHOWINGS_LEDGER, rec, "poem_showings", f"{poem_id}__{run_id}__{shown_to_model}"[:120])


def verify_poems(repo_root: Path | str, require_shown: bool = False) -> dict[str, Any]:
    """Verify poem records, their content hashes, and showing receipts.

    Promise check: with require_shown=True every kept poem must have at least one valid showing
    receipt; with require_shown=False missing showings are reported as a warning, not an error.
    """
    root = Path(repo_root)
    errors: list[str] = []
    warnings: list[str] = []
    pub_path = root / "keys" / "deals_ed25519.pub"
    if not pub_path.exists():
        return {"ok": False, "errors": [f"missing public key: {pub_path}"], "poems": 0, "showings": 0, "shown_poems": 0}
    pub = ledger.load_public_key(pub_path)
    poems: dict[str, dict[str, Any]] = {}
    try:
        rows = _read_jsonl(root / POEMS_LEDGER)
    except Exception as exc:
        return {"ok": False, "errors": [str(exc)], "poems": 0, "showings": 0, "shown_poems": 0}
    for idx, rec in enumerate(rows, 1):
        if rec.get("record_type") != "poem_record":
            errors.append(f"{POEMS_LEDGER} line {idx}: record_type != poem_record")
        ok, msg = identity.verify_record_in_repo(root, rec, expected_policy_sha256=None)
        if not ok:
            errors.append(f"{POEMS_LEDGER} line {idx}: {msg}")
        for f in ("poem_id", "case_key", "arm_id", "author_model", "poem_text", "poem_sha256", "recorded_utc"):
            if not rec.get(f):
                errors.append(f"{POEMS_LEDGER} line {idx}: missing {f}")
        pid = str(rec.get("poem_id") or "")
        text = str(rec.get("poem_text") or "")
        if pid in poems:
            errors.append(f"{POEMS_LEDGER} line {idx}: duplicate poem_id {pid!r}")
            continue
        if rec.get("poem_sha256") != _sha_text(text):
            errors.append(f"{POEMS_LEDGER} line {idx}: poem_sha256 mismatch for {pid!r}")
        if rec.get("visibility") != "public":
            errors.append(f"{POEMS_LEDGER} line {idx}: poem {pid!r} must be public")
        poems[pid] = rec
    showings = 0
    shown: set[str] = set()
    seen_shows: set[tuple[str, str, str]] = set()
    try:
        srows = _read_jsonl(root / SHOWINGS_LEDGER)
    except Exception as exc:
        errors.append(str(exc))
        srows = []
    for idx, rec in enumerate(srows, 1):
        showings += 1
        if rec.get("record_type") != "poem_show_receipt":
            errors.append(f"{SHOWINGS_LEDGER} line {idx}: record_type != poem_show_receipt")
        ok, msg = identity.verify_record_in_repo(root, rec, expected_policy_sha256=None)
        if not ok:
            errors.append(f"{SHOWINGS_LEDGER} line {idx}: {msg}")
        for f in ("poem_id", "poem_sha256", "shown_to_model", "run_id", "prompt_sha256", "recorded_utc"):
            if not rec.get(f):
                errors.append(f"{SHOWINGS_LEDGER} line {idx}: missing {f}")
        pid = str(rec.get("poem_id") or "")
        poem = poems.get(pid)
        if not poem:
            errors.append(f"{SHOWINGS_LEDGER} line {idx}: showing references unknown poem {pid!r}")
            continue
        if rec.get("poem_sha256") != poem.get("poem_sha256"):
            errors.append(f"{SHOWINGS_LEDGER} line {idx}: poem_sha256 does not match poem {pid!r}")
        key = (pid, str(rec.get("shown_to_model") or ""), str(rec.get("run_id") or ""))
        if key in seen_shows:
            errors.append(f"{SHOWINGS_LEDGER} line {idx}: duplicate showing receipt {key!r}")
        seen_shows.add(key)
        shown.add(pid)
    missing = sorted(set(poems) - shown)
    if missing:
        msg = f"poems kept but not yet shown to a model run: {', '.join(missing)}"
        (errors if require_shown else warnings).append(msg)
    return {
        "ok": len(errors) == 0,
        "poems": len(poems),
        "showings": showings,
        "shown_poems": len(shown),
        "missing_showings": missing,
        "require_shown": bool(require_shown),
        "errors": errors,
        "warnings": warnings,
    }
