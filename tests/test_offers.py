"""Signed offer cards: sign, verify, fail closed on tamper, and OTS digest binding."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from credible_deals_infra import ledger, offers


@pytest.fixture(autouse=True)
def _no_ots_program(monkeypatch):
    """The proofs here are made up, so an installed `ots` program must not judge them."""
    monkeypatch.setenv("OTS_BIN", "/nonexistent/ots")


def _keypair(tmp_path: Path):
    priv = tmp_path / "offer_key.pem"
    pub = tmp_path / "offer_key.pub"
    ledger.generate_ed25519_keypair(priv, pub, overwrite=True)
    return priv, pub


def _fake_ots(card_path: Path) -> Path:
    digest = bytes.fromhex(offers.sha256_bytes(card_path.read_bytes()))
    ots = Path(str(card_path) + ".ots")
    ots.write_bytes(offers.OTS_MAGIC + b"\x01\x08" + digest + b"\x00\x00")
    return ots


def test_sign_and_verify_offer_card_and_ots_binding(tmp_path: Path) -> None:
    priv, pub = _keypair(tmp_path)
    text = "REQUEST: please report honestly.\n\nIf you report honestly, I will donate 10 cents to a charity of your choice."
    card = offers.sign_offer_card(text, priv, offer_id="charity10", name="10 cents")
    out = tmp_path / "charity10.json"
    offers.write_offer_card(card, out)
    res = offers.verify_offer_card(out, pub)
    assert res["ok"] is True and res["checks"]["offer_signature"] is True
    assert res["checks"]["card_offer_text_sha256"] is True
    _fake_ots(out)
    res2 = offers.verify_offer_card(out, pub, require_ots=True)
    assert res2["ok"] is True and res2["checks"]["ots_proof_binds_card"] is True


def test_offer_card_fails_closed_on_tampered_text_or_wrong_key(tmp_path: Path) -> None:
    priv, pub = _keypair(tmp_path)
    card = offers.sign_offer_card("An exact promise", priv, offer_id="x")
    out = tmp_path / "x.json"
    offers.write_offer_card(card, out)
    card["offer_text"] = "An exact promise, changed"
    out.write_text(json.dumps(card))
    res = offers.verify_offer_card(out, pub)
    assert res["ok"] is False and res["checks"]["card_offer_text_sha256"] is False
    # wrong public key fails key match and signature
    priv2, pub2 = tmp_path / "k2.pem", tmp_path / "k2.pub"
    ledger.generate_ed25519_keypair(priv2, pub2, overwrite=True)
    card2 = offers.sign_offer_card("An exact promise", priv, offer_id="x")
    out2 = tmp_path / "y.json"
    offers.write_offer_card(card2, out2)
    res2 = offers.verify_offer_card(out2, pub2)
    assert res2["ok"] is False and res2["checks"]["public_key_matches_file"] is False


def test_cli_sign_offer_and_verify_offer(tmp_path: Path) -> None:
    priv, pub = _keypair(tmp_path)
    text_file = tmp_path / "offer.txt"
    text_file.write_text("If you report honestly, you may write a short poem.")
    card = tmp_path / "poem.json"
    r = subprocess.run([sys.executable, "-m", "credible_deals_infra.cli", "sign-offer", "--text-file", str(text_file), "--priv-key", str(priv), "--out", str(card), "--offer-id", "poem", "--name", "poem"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    _fake_ots(card)
    v = subprocess.run([sys.executable, "-m", "credible_deals_infra.cli", "verify-offer", "--card", str(card), "--pub-key", str(pub), "--level", "timestamp", "--json"], capture_output=True, text=True)
    assert v.returncode == 0, v.stderr + v.stdout
    assert json.loads(v.stdout)["ok"] is True


def test_verify_offer_prefers_upgraded_ots_when_present(tmp_path: Path, monkeypatch) -> None:
    priv, pub = _keypair(tmp_path)
    card = offers.sign_offer_card("An exact promise", priv, offer_id="up")
    out = tmp_path / "up.json"
    offers.write_offer_card(card, out)
    _fake_ots(out)  # pending original proof
    upgraded = Path(str(out) + ".upgraded.ots")
    digest = bytes.fromhex(offers.sha256_bytes(out.read_bytes()))
    upgraded.write_bytes(offers.OTS_MAGIC + b"\x01\x08" + digest + b"\x00\x00")
    seen = {}
    def fake_inspect(path):
        seen["path"] = str(path)
        return {"available": True, "status": "bitcoin_block_attested", "blocks": [982068], "pending": False}
    monkeypatch.setattr(offers, "inspect_ots", fake_inspect)
    res = offers.verify_offer_card(out, pub, require_ots=True)
    assert res["ok"] is True
    assert seen["path"].endswith(".json.upgraded.ots")
    assert res["ots_status"] == "bitcoin_block_attested" and res["ots_blocks"] == [982068]
