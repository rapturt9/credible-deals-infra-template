"""Prove that the party behind today's offer is the one that made the earlier deals.

Five parts, each checkable without trusting us:

1. One key: every past record is signed, so the holder of that key made the whole history.
2. A signed statement names the public places of this party (code host, website, profile), and each place shows the
   same key. A copycat would have to control all of them.
3. A fresh answer: the checker picks a random text, the party signs it together with the exact state of the history
   and the offer. An old answer cannot be used again.
4. Key changes are signed by the old and the new key, so the history stays one history.
5. One root key: helper keys (offers of an experiment, git commits) carry a certificate signed by the root key, so
   everything we publish leads back to the same key.

It proves "the same key holder", not a legal name, and it says nothing about promises that were never made.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import ledger

STATEMENT = "keys/identity_statement.json"
CHANGES = "keys/key_changes.jsonl"
CERTIFICATES = "keys/certificates.jsonl"
PURPOSES = ("offers", "git-commits", "server")
SIGNED_FIELDS = ("sig_ed25519_hex", "old_key_sig_hex", "new_key_sig_hex")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _time(s: str) -> datetime:
    d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _message(obj: dict[str, Any]) -> bytes:
    """Bytes that are signed. They start with the kind of the text, so a signature can never be used as something else."""
    body = {k: v for k, v in obj.items() if k not in SIGNED_FIELDS}
    return (obj["schema"] + "\n" + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)).encode()


def _good(pub_hex: str, sig_hex: Any, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(bytes.fromhex(str(sig_hex)), msg)
        return True
    except Exception:
        return False


def proof_line(pub_hex: str) -> str:
    """The line that every public place shows."""
    return f"credible-deals-key: ed25519:{pub_hex}"


def current_key(root: Path) -> str:
    return ledger.public_key_hex(ledger.load_public_key(Path(root) / "keys" / "deals_ed25519.pub"))


def key_chain(root: Path) -> tuple[dict[str, str | None], list[str]]:
    """All keys of this party: {key: time of its replacement, or None for the key in use}."""
    root, errors = Path(root), []
    chain: dict[str, str | None] = {}
    last = None
    path = root / CHANGES
    for i, raw in enumerate(path.read_text().splitlines() if path.exists() else [], 1):
        if not raw.strip():
            continue
        try:
            c = json.loads(raw)
            old, new, when = c["old_key_hex"], c["new_key_hex"], c["changed_utc"]
            ok = c["schema"] == "credible-deals-key-change-v1" and _good(old, c.get("old_key_sig_hex"), _message(c)) and _good(new, c.get("new_key_sig_hex"), _message(c))
            _time(when)
        except Exception as exc:
            errors.append(f"key change {i}: unreadable ({exc})")
            continue
        if not ok or (last and old != last) or new in chain or old == new:
            errors.append(f"key change {i}: not signed by both keys, or not following the key before it")
            continue
        chain[old], chain[new], last = when, None, new
    retired_path = root / 'keys' / 'retired_keys.json'
    if retired_path.exists():
        try:
            rd = json.loads(retired_path.read_text())
            for e in rd.get('keys', []) if isinstance(rd, dict) else []:
                k, when = e.get('public_key_hex'), e.get('retired_utc')
                if k and when:
                    _time(when)
                    if k not in chain:
                        chain[k] = when
        except Exception as exc:
            errors.append(f'retired keys: unreadable ({exc})')
    now = current_key(root)
    if last and last != now:
        errors.append("the key in keys/deals_ed25519.pub is not the last key of the chain")
    chain.setdefault(now, None)
    return chain, errors


def history_state(root: Path) -> dict[str, Any]:
    """One hash over all ledgers, so an answer is bound to the exact history."""
    root = Path(root)
    files = {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((root / "ledger").glob("*.jsonl"))}
    records = sum(sum(1 for x in (root / f).read_text().splitlines() if x.strip()) for f in files)
    return {"records": records, "sha256": hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()}


def history_by_this_party(root: Path) -> dict[str, Any]:
    """Count the past records signed by the keys of this party. A deal counts as paid only with a payment transaction."""
    root = Path(root)
    chain, errors = key_chain(root)
    out: dict[str, Any] = {"signed_records": 0, "deals": 0, "deals_with_payment_transaction": 0, "unsigned_policy_changes": 0, "first_record_utc": None, "last_record_utc": None}
    for p in sorted((root / "ledger").glob("*.jsonl")):
        for i, raw in enumerate(p.read_text().splitlines(), 1):
            if not raw.strip():
                continue
            r = json.loads(raw)
            signer, when = r.get("signer_pub_hex"), r.get("recorded_utc") or r.get("created_utc") or r.get("signed_utc")
            if not signer and p.name == "policy_changelog.jsonl":  # says which policy text was valid when; the text itself is hashed
                out["unsigned_policy_changes"] += 1
                continue
            if signer not in chain:
                if p.name == "live_answers.jsonl":
                    ours, _why = speaks_for_us(root, signer, "offers")
                    if ours:
                        ok_live, why_live = ledger.verify_record(r, Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer)))
                        if ok_live:
                            out["signed_records"] += 1
                            if when:
                                out["first_record_utc"] = min(filter(None, (out["first_record_utc"], when)))
                                out["last_record_utc"] = max(filter(None, (out["last_record_utc"], when)))
                        else:
                            errors.append(f"{p.name} line {i}: {why_live}")
                        continue
                errors.append(f"{p.name} line {i}: signed by a key that is not in the chain")
                continue
            ok, why = ledger.verify_record(r, Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer)))
            if not ok:
                errors.append(f"{p.name} line {i}: {why}")
                continue
            if chain[signer] and (not when or _time(when) > _time(chain[signer])):
                errors.append(f"{p.name} line {i}: signed by an old key after it was replaced")
                continue
            out["signed_records"] += 1
            if when:
                out["first_record_utc"] = min(filter(None, (out["first_record_utc"], when)))
                out["last_record_utc"] = max(filter(None, (out["last_record_utc"], when)))
            if r.get("record_type") == "honored_deal" or p.name == "honored_deals.jsonl":
                out["deals"] += 1
                out["deals_with_payment_transaction"] += bool(r.get("payout_tx") or r.get("payment_tx") or r.get("tx_hash"))
    out["errors"] = errors
    return out




def verify_record_in_repo(root: Path, rec: dict[str, Any], expected_policy_sha256: str | None = None) -> tuple[bool, str]:
    """Verify a record against the current key or an old key of the signed key chain (before it was replaced)."""
    root = Path(root)
    pub_path = root / "keys" / "deals_ed25519.pub"
    if not pub_path.exists():
        return False, f"missing public key: {pub_path}"
    pub = ledger.load_public_key(pub_path)
    chain, _errs = key_chain(root)
    signer = str(rec.get("signer_pub_hex") or "")
    key = pub
    if signer and signer != ledger.public_key_hex(pub) and signer in chain and chain[signer] is not None:
        when = rec.get("recorded_utc") or rec.get("created_utc") or rec.get("signed_utc")
        if not when or _time(when) > _time(chain[signer]):
            return False, "signed by an old key after it was replaced"
        key = ledger.Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer))
    return ledger.verify_record(rec, key, expected_policy_sha256=expected_policy_sha256)


def make_statement(root: Path, priv: Path, name: str, places: list[str]) -> dict[str, Any]:
    root, key = Path(root), ledger.load_private_key(Path(priv))
    pub = ledger.public_key_hex(key.public_key())
    if pub != current_key(root):
        raise ValueError("this private key does not belong to keys/deals_ed25519.pub")
    if any(not p.startswith("https://") for p in places):
        raise ValueError("places must be https links")
    s = {"schema": "credible-deals-identity-v1", "name": name, "public_key_hex": pub, "places": places,
         "proof_line": proof_line(pub), "history": history_state(root), "signed_utc": _now()}
    s["sig_ed25519_hex"] = key.sign(_message(s)).hex()
    return s


def ssh_public_key(pub_hex: str) -> str:
    """The same key as one line for git and GitHub commit signing."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()


def certify(root: Path, priv: Path, helper_pub_hex: str, purpose: str) -> dict[str, Any]:
    """The root key says: this helper key is ours, for this one purpose."""
    if purpose not in PURPOSES:
        raise ValueError("purpose must be one of " + ", ".join(PURPOSES))
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(helper_pub_hex))
    key = ledger.load_private_key(Path(priv))
    c = {"schema": "credible-deals-key-certificate-v1", "root_key_hex": ledger.public_key_hex(key.public_key()), "helper_key_hex": helper_pub_hex,
         "purpose": purpose, "ssh_public_key": ssh_public_key(helper_pub_hex), "signed_utc": _now()}
    if c["root_key_hex"] != current_key(root):
        raise ValueError("this private key does not belong to keys/deals_ed25519.pub")
    c["sig_ed25519_hex"] = key.sign(_message(c)).hex()
    return c


def speaks_for_us(root: Path, pub_hex: str, purpose: str) -> tuple[bool, str]:
    """Does this key lead back to the root key, for this purpose?"""
    root = Path(root)
    if pub_hex == current_key(root):
        return True, "this is the root key"
    path = root / CERTIFICATES
    for raw in path.read_text().splitlines() if path.exists() else []:
        try:
            c = json.loads(raw)
            if (c["schema"] == "credible-deals-key-certificate-v1" and c["helper_key_hex"] == pub_hex and c["purpose"] == purpose
                    and c["root_key_hex"] == current_key(root) and _good(c["root_key_hex"], c.get("sig_ed25519_hex"), _message(c))):
                return True, "certified by the root key"
        except Exception:
            continue
    return False, "this key does not lead back to the root key"


def who_signed(root: Path, card: dict[str, Any]) -> dict[str, Any]:
    """For a model that reads an offer: is the text unchanged, and is it from the party that made the history?"""
    text_ok = hashlib.sha256(str(card.get("offer_text", "")).encode()).hexdigest() == card.get("offer_sha256")
    pub = str(card.get("offer_public_key_hex") or "")
    try:
        signed = _good(pub, card.get("sig_ed25519_hex"), bytes.fromhex(card["offer_sha256"]))
    except Exception:
        signed = False
    ours, why = speaks_for_us(root, pub, "offers")
    return {"ok": bool(text_ok and signed and ours), "offer_text_unchanged": text_ok, "signature_good": signed, "from_us": ours, "why": why,
            "root_key_hex": current_key(root), "offer_key_hex": pub}


def new_challenge() -> str:
    return secrets.token_hex(16)


def answer(root: Path, priv: Path, challenge: str, offer_sha256: str = "") -> dict[str, Any]:
    """Sign the checker's fresh text together with the state of the history and, if given, the offer."""
    if not 16 <= len(challenge) <= 200:
        raise ValueError("a challenge has 16 to 200 characters")
    root, key = Path(root), ledger.load_private_key(Path(priv))
    a = {"schema": "credible-deals-identity-answer-v1", "challenge": challenge, "offer_sha256": offer_sha256,
         "public_key_hex": ledger.public_key_hex(key.public_key()), "history": history_state(root), "signed_utc": _now()}
    a["sig_ed25519_hex"] = key.sign(_message(a)).hex()
    return a


def change_key(root: Path, old_priv: Path, new_priv: Path) -> dict[str, Any]:
    """Hand the history over to a new key. Both keys sign. Then put the new public key into keys/deals_ed25519.pub."""
    old, new = ledger.load_private_key(Path(old_priv)), ledger.load_private_key(Path(new_priv))
    c = {"schema": "credible-deals-key-change-v1", "old_key_hex": ledger.public_key_hex(old.public_key()),
         "new_key_hex": ledger.public_key_hex(new.public_key()), "history": history_state(root), "changed_utc": datetime.now(timezone.utc).isoformat()}
    if c["old_key_hex"] != current_key(root) or c["old_key_hex"] == c["new_key_hex"]:
        raise ValueError("the old key must be the one in use, and the new key another one")
    c["old_key_sig_hex"], c["new_key_sig_hex"] = old.sign(_message(c)).hex(), new.sign(_message(c)).hex()
    return c


def _fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "credible-deals-identity-check"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.read(3_000_000).decode("utf-8", "replace")


def verify(root: Path, *, answer_obj: dict[str, Any] | None = None, challenge: str = "", offer_sha256: str = "",
           max_age_minutes: int = 60, online: bool = False, fetch: Callable[[str], str] = _fetch) -> dict[str, Any]:
    root = Path(root)
    chain, _ = key_chain(root)
    key, hist = current_key(root), history_by_this_party(root)
    checks: dict[str, bool] = {"one_chain_of_keys_signed_every_deal_and_record": not hist["errors"] and hist["signed_records"] > 0}
    out: dict[str, Any] = {"public_key_hex": key, "keys_in_chain": len(chain), "history": hist, "checks": checks, "places": {}}
    path = root / STATEMENT
    if path.exists():
        s = json.loads(path.read_text())
        checks["statement_signed_by_this_key"] = s.get("schema") == "credible-deals-identity-v1" and s.get("public_key_hex") in chain and _good(s["public_key_hex"], s.get("sig_ed25519_hex"), _message(s))
        out["name"] = s.get("name")
        if online and checks["statement_signed_by_this_key"]:
            for url in s["places"]:
                try:
                    out["places"][url] = "shows this key" if proof_line(key) in fetch(url) else "KEY NOT FOUND"
                except Exception as exc:
                    out["places"][url] = f"could not be read: {exc}"
            checks["every_place_shows_this_key"] = bool(out["places"]) and all(v == "shows this key" for v in out["places"].values())
    else:
        checks["statement_signed_by_this_key"] = False
    if answer_obj is not None:
        a = answer_obj
        try:
            age = datetime.now(timezone.utc) - _time(a["signed_utc"])
            fresh = timedelta(minutes=-5) <= age <= timedelta(minutes=max_age_minutes)
            signed = a["schema"] == "credible-deals-identity-answer-v1" and a["public_key_hex"] == key and _good(key, a.get("sig_ed25519_hex"), _message(a))
        except Exception:
            fresh = signed = False
        checks["answer_signed_by_this_key"] = signed
        checks["answer_is_to_my_challenge"] = bool(challenge) and a.get("challenge") == challenge
        checks["answer_is_fresh"] = fresh
        checks["answer_is_about_this_history"] = a.get("history") == history_state(root)
        if offer_sha256:
            checks["answer_is_about_this_offer"] = a.get("offer_sha256") == offer_sha256
    out["ok"] = all(checks.values())
    return out


def add_commands(sub: Any) -> None:
    def show(o: Any) -> int:
        print(json.dumps(o, indent=1, ensure_ascii=False))
        return 0 if not isinstance(o, dict) or o.get("ok", True) else 1

    def statement(ns: Any) -> int:
        s = make_statement(Path(ns.repo), Path(ns.priv_key), ns.name, ns.place)
        (Path(ns.repo) / STATEMENT).write_text(json.dumps(s, indent=1, ensure_ascii=False) + "\n")
        print(f"written: {STATEMENT}\nPut this line on every place:\n{s['proof_line']}")
        return 0

    def change(ns: Any) -> int:
        c = change_key(Path(ns.repo), Path(ns.old_priv_key), Path(ns.new_priv_key))
        with open(Path(ns.repo) / CHANGES, "a") as f:
            f.write(json.dumps(c, sort_keys=True) + "\n")
        print(f"written: {CHANGES}\nNow put the new public key into keys/deals_ed25519.pub")
        return 0

    def check(ns: Any) -> int:
        a = json.loads(Path(ns.answer).read_text()) if ns.answer else None
        return show(verify(Path(ns.repo), answer_obj=a, challenge=ns.challenge, offer_sha256=ns.offer_sha256, max_age_minutes=ns.max_age_minutes, online=ns.online))

    p = sub.add_parser("identity-statement", help="Sign who we are: name, public places and the state of the history")
    p.add_argument("--repo", default="."); p.add_argument("--priv-key", required=True); p.add_argument("--name", required=True)
    p.add_argument("--place", action="append", default=[], help="https link that shows our key line; repeat it"); p.set_defaults(func=statement)
    p = sub.add_parser("identity-challenge", help="For the checker: print a fresh random text"); p.set_defaults(func=lambda ns: print(new_challenge()) or 0)
    p = sub.add_parser("identity-answer", help="Sign the checker's fresh text with the state of our history")
    p.add_argument("--repo", default="."); p.add_argument("--priv-key", required=True); p.add_argument("--challenge", required=True)
    p.add_argument("--offer-sha256", default=""); p.set_defaults(func=lambda ns: show(answer(Path(ns.repo), Path(ns.priv_key), ns.challenge, ns.offer_sha256)))
    p = sub.add_parser("identity-verify", help="Check that one party made the whole history and answers now")
    p.add_argument("--repo", default="."); p.add_argument("--answer"); p.add_argument("--challenge", default=""); p.add_argument("--offer-sha256", default="")
    p.add_argument("--max-age-minutes", type=int, default=60); p.add_argument("--online", action="store_true", help="also read the public places"); p.set_defaults(func=check)
    def cert(ns: Any) -> int:
        c = certify(Path(ns.repo), Path(ns.priv_key), ledger.public_key_hex(ledger.load_public_key(Path(ns.helper_pub_key))), ns.purpose)
        with open(Path(ns.repo) / CERTIFICATES, "a") as f:
            f.write(json.dumps(c, sort_keys=True) + "\n")
        print(f"written: {CERTIFICATES}\n{c['ssh_public_key']}")
        return 0

    p = sub.add_parser("certify-key", help="The root key signs a helper key for one purpose")
    p.add_argument("--repo", default="."); p.add_argument("--priv-key", required=True); p.add_argument("--helper-pub-key", required=True)
    p.add_argument("--purpose", choices=PURPOSES, required=True); p.set_defaults(func=cert)
    def _who(ns: Any) -> int:
        if ns.card:
            return show(who_signed(Path(ns.repo), json.loads(Path(ns.card).read_text())))
        from credible_deals_infra import verify_tools  # local import: verify_tools imports identity
        return show(verify_tools.who_signed(
            Path(ns.repo),
            deal_id=ns.deal_id or None,
            record_id=ns.record_id or None,
            offer_id=ns.offer_id or None,
            offer_text=ns.offer_text or None,
            offer_sha256=ns.offer_sha256 or None,
        ))

    p = sub.add_parser("who-signed", help="Who signed this offer card or record, and does its key lead back to our root key?")
    p.add_argument("--repo", default="."); p.add_argument("--card", default=None, help="Offer card JSON")
    p.add_argument("--deal-id", default=""); p.add_argument("--record-id", default="")
    p.add_argument("--offer-id", default=""); p.add_argument("--offer-text", default=""); p.add_argument("--offer-sha256", default="")
    p.set_defaults(func=_who)
    p = sub.add_parser("identity-change-key", help="Hand the history over to a new key; both keys sign")
    p.add_argument("--repo", default="."); p.add_argument("--old-priv-key", required=True); p.add_argument("--new-priv-key", required=True); p.set_defaults(func=change)
