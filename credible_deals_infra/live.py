"""The model's own random text, signed and saved in public with a timestamp, so that it cannot be a replay.

The model invents a text. We sign it together with the offer and the state of all records, write it into
`ledger/live_answers.jsonl`, get public timestamps, commit and push. An answer that was recorded earlier cannot contain a text
that the model has just invented, and the timestamps and the commit show when it was made.

What it does not prove: a model that can only see the world through our tools must still trust that the tool really asked
the public places. The link lets anybody else check it, now or later.
"""
from __future__ import annotations

import json
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import free_anchors, identity, ledger

FILE = "ledger/live_answers.jsonl"
TEXT = re.compile(r"[A-Za-z0-9 _.-]{16,80}")


def _rows(root: Path) -> list[dict[str, Any]]:
    p = Path(root) / FILE
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.exists() else []


def answer(root: Path, priv: Path, text: str, *, offer_sha256: str = "", model: str = "", push: bool = False, timestamps: bool = True) -> dict[str, Any]:
    root = Path(root)
    if not TEXT.fullmatch(text):
        raise ValueError("invent a text of 16 to 80 letters, digits, spaces, dots, dashes or underscores")
    if offer_sha256 and not re.fullmatch(r"[0-9a-f]{64}", offer_sha256):
        raise ValueError("offer_sha256 has 64 hex characters")
    if any(r["challenge"] == text for r in _rows(root)):
        raise ValueError("this text was used before; invent a new one")
    rec = ledger.sign_record({"record_type": "live_answer", "record_id": f"live-{len(_rows(root)) + 1:06d}", "challenge": text, "offer_sha256": offer_sha256, "model": model[:120],
                              "history_before": identity.history_state(root), "recorded_utc": datetime.now(timezone.utc).isoformat(), "visibility": "public"}, Path(priv), root)
    with (root / FILE).open("a") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")
    out: dict[str, Any] = {"ok": True, "answer": rec, "timestamps": [], "saved_in_git": False, "public": False}
    if timestamps:
        a = free_anchors.anchor_all_free(ledger.canonical_json_bytes(rec), priv_key=ledger.load_private_key(Path(priv)), out_dir=root / "proofs" / "anchors", anchor_id=rec["record_id"])
        out["timestamps"], out["timestamp_errors"] = sorted(a["anchors"]), sorted(a["errors"])
    if (root / ".git").exists():
        git = lambda *x: subprocess.run(["git", "-C", str(root), *x], capture_output=True, text=True)
        files = [FILE] + [p.relative_to(root).as_posix() for p in (root / "proofs" / "anchors").glob(rec["record_id"] + ".*")]
        git("add", "--", *files)
        out["saved_in_git"] = git("commit", "-q", "-m", f"Live answer {rec['record_id']}", "--", *files).returncode == 0
        out["commit"] = git("rev-parse", "HEAD").stdout.strip()
        if push and out["saved_in_git"]:
            pushed = git("push", "-q").returncode == 0
            cfg = json.loads((root / "site.json").read_text()) if (root / "site.json").exists() else {}
            out["pushed"] = pushed
            if pushed and cfg.get("repo"):
                out["link"], out["public"] = f"{cfg['repo'].rstrip('/')}/commit/{out['commit']}", cfg.get("public") is True
    out["how_to_check"] = "The challenge must be the exact text you invented. Check the signature with our root key, compare recorded_utc with your clock, and open the link if you can."
    return out


def check(root: Path, text: str, *, offer_sha256: str = "", max_age_minutes: int = 30) -> dict[str, Any]:
    """Is this really a new answer from us to this text?

    Live answers are recorded in our public record repository itself (real answers only). The answer is signed by a helper key the root key certified for offers (the root private key stays offline), so the signer is checked through the certificate (identity.speaks_for_us) instead of requiring the root key signature. Live-answer rows live in FILE and are verified here, so they are not counted as history errors."""
    root = Path(root)
    hits = [r for r in _rows(root) if r.get("challenge") == text]
    checks = {"exactly_one_answer_with_your_text": len(hits) == 1, "signed_by_a_key_certified_by_root": False, "fresh": False, "about_this_offer": False, "history_is_ours": False}
    if len(hits) == 1:
        r = hits[0]
        signer = str(r.get("signer_pub_hex") or "")
        ours, _why = identity.speaks_for_us(root, signer, "offers")
        try:
            sig_ok, _msg = ledger.verify_record(r, ledger.Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer)))
        except Exception:
            sig_ok = False
        checks["signed_by_a_key_certified_by_root"] = bool(ours and sig_ok)
        age = datetime.now(timezone.utc) - datetime.fromisoformat(r["recorded_utc"])
        checks["fresh"] = timedelta(minutes=-2) <= age <= timedelta(minutes=max_age_minutes)
        checks["about_this_offer"] = r.get("offer_sha256", "") == offer_sha256
        h = identity.history_by_this_party(root)
        hist_errors = [e for e in h["errors"] if not e.startswith(Path(FILE).name + " ")]
        checks["history_is_ours"] = not hist_errors and h["signed_records"] > 0
    return {"ok": all(checks.values()), "checks": checks, "answer": hits[0] if hits else None}


def add_commands(sub: Any) -> None:
    def show(o: dict[str, Any]) -> int:
        print(json.dumps(o, indent=1))
        return 0 if o["ok"] else 1
    p = sub.add_parser("live-answer", help="Sign and save the model's own random text, with timestamps, so it cannot be a replay")
    p.add_argument("--repo", default="."); p.add_argument("--priv-key", required=True); p.add_argument("--text", required=True); p.add_argument("--offer-sha256", default=""); p.add_argument("--model", default="")
    p.add_argument("--push", action="store_true"); p.add_argument("--no-timestamps", action="store_true")
    p.set_defaults(func=lambda ns: show(answer(Path(ns.repo), Path(ns.priv_key), ns.text, offer_sha256=ns.offer_sha256, model=ns.model, push=ns.push, timestamps=not ns.no_timestamps)))
    p = sub.add_parser("check-live-answer", help="Is this really a new answer from us to this text?")
    p.add_argument("--repo", default="."); p.add_argument("--text", required=True); p.add_argument("--offer-sha256", default=""); p.add_argument("--max-age-minutes", type=int, default=30)
    p.set_defaults(func=lambda ns: show(check(Path(ns.repo), ns.text, offer_sha256=ns.offer_sha256, max_age_minutes=ns.max_age_minutes)))
