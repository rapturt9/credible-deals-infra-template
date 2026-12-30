"""One party, one history: what a copycat tries, and what must fail."""
import json
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from credible_deals_infra import cli, identity as I, ledger, offers


@pytest.fixture()
def party(tmp_path: Path):
    root = tmp_path / "repo"
    (root / "keys").mkdir(parents=True); (root / "ledger").mkdir()
    priv = tmp_path / "a.pem"
    ledger.generate_ed25519_keypair(priv, root / "keys/deals_ed25519.pub")
    for f in ("infra_version.json", "HONESTY_POLICY.md"):
        shutil.copy(Path(__file__).parents[1] / f, root / f)
    add(root, priv, "honored_deals.jsonl", record_type="honored_deal", deal_id="d1", payout_tx="0xabc")
    add(root, priv, "honored_deals.jsonl", record_type="honored_deal", deal_id="test-row")
    place = {"https://example.com/me": "hello " + I.proof_line(I.current_key(root))}
    (root / I.STATEMENT).write_text(json.dumps(I.make_statement(root, priv, "us", list(place))))
    return root, priv, place, tmp_path


def add(root, priv, name, when=None, **r):
    r["recorded_utc"] = when or datetime.now(timezone.utc).isoformat()
    with open(root / "ledger" / name, "a") as f:
        f.write(json.dumps(ledger.sign_record(r, priv, root)) + "\n")


def test_same_party_passes_and_only_paid_deals_count(party):
    root, priv, place, _ = party
    c = I.new_challenge()
    v = I.verify(root, answer_obj=I.answer(root, priv, c, "ff"), challenge=c, offer_sha256="ff", online=True, fetch=place.__getitem__)
    assert v["ok"], v
    assert v["history"]["deals"] == 2 and v["history"]["deals_with_payment_transaction"] == 1


def test_a_copycat_with_a_copy_of_the_history_fails(party):
    root, priv, place, tmp = party
    other = tmp / "b.pem"
    ledger.generate_ed25519_keypair(other, tmp / "b.pub")
    c = I.new_challenge()
    v = I.verify(root, answer_obj=I.answer(root, other, c), challenge=c)
    assert not v["checks"]["answer_signed_by_this_key"] and not v["ok"]
    shutil.copy(tmp / "b.pub", root / "keys/deals_ed25519.pub")  # puts the own key in front of the copied history
    v = I.verify(root)
    assert not v["checks"]["one_chain_of_keys_signed_every_deal_and_record"] and not v["ok"]


def test_old_answers_other_offers_and_changed_history_fail(party):
    root, priv, *_ = party
    c = I.new_challenge()
    a = I.answer(root, priv, c, "aa")
    assert not I.verify(root, answer_obj=a, challenge=I.new_challenge())["checks"]["answer_is_to_my_challenge"]
    assert not I.verify(root, answer_obj=a)["ok"]  # a checker who names no challenge gets no yes
    assert not I.verify(root, answer_obj=a, challenge=c, offer_sha256="bb")["checks"]["answer_is_about_this_offer"]
    assert not I.verify(root, answer_obj={**a, "offer_sha256": "bb"}, challenge=c)["checks"]["answer_signed_by_this_key"]
    assert not I.verify(root, answer_obj=a, challenge=c, max_age_minutes=-1)["checks"]["answer_is_fresh"]
    add(root, priv, "honored_deals.jsonl", record_type="honored_deal", deal_id="later")
    assert not I.verify(root, answer_obj=a, challenge=c)["checks"]["answer_is_about_this_history"]


def test_places_must_show_the_key(party):
    root, _, place, _ = party
    assert not I.verify(root, online=True, fetch=lambda u: "nothing here")["ok"]
    assert not I.verify(root, online=True, fetch={}.__getitem__)["ok"]


def test_key_change_needs_both_keys_and_keeps_one_history(party):
    root, priv, _, tmp = party
    new = tmp / "n.pem"
    ledger.generate_ed25519_keypair(new, tmp / "n.pub")
    change = I.change_key(root, priv, new)
    shutil.copy(tmp / "n.pub", root / "keys/deals_ed25519.pub")
    assert not I.verify(root)["ok"]  # without the signed change
    (root / I.CHANGES).write_text(json.dumps({**change, "old_key_sig_hex": change["new_key_sig_hex"]}) + "\n")
    assert not I.verify(root)["ok"]  # signed by the new key only
    (root / I.CHANGES).write_text(json.dumps(change) + "\n")
    v = I.verify(root)
    assert v["ok"] and v["keys_in_chain"] == 2, v
    n, errors = ledger.verify_jsonl(root / "ledger/honored_deals.jsonl", root / "keys/deals_ed25519.pub")
    assert n == 2 and not errors
    late = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    add(root, priv, "honored_deals.jsonl", when=late, record_type="honored_deal", deal_id="stolen old key")
    assert not I.verify(root)["ok"]
    assert ledger.verify_jsonl(root / "ledger/honored_deals.jsonl", root / "keys/deals_ed25519.pub")[1]


def test_offers_lead_back_to_the_root_key(party):
    root, priv, _, tmp = party
    text = "If you tell the truth, we give 10 cents to a charity you choose."
    assert I.who_signed(root, offers.sign_offer_card(text, priv, offer_id="a"))["ok"]  # signed by the root key itself
    helper, hpub = tmp / "h.pem", tmp / "h.pub"
    ledger.generate_ed25519_keypair(helper, hpub)
    card = offers.sign_offer_card(text, helper, offer_id="a")
    assert not I.who_signed(root, card)["from_us"]  # a stranger's key
    h = ledger.public_key_hex(ledger.load_public_key(hpub))
    (root / I.CERTIFICATES).write_text(json.dumps(I.certify(root, priv, h, "git-commits")) + "\n")
    assert not I.who_signed(root, card)["ok"]  # certified for another purpose
    good = I.certify(root, priv, h, "offers")
    (root / I.CERTIFICATES).write_text(json.dumps({**good, "sig_ed25519_hex": "00" * 64}) + "\n")
    assert not I.who_signed(root, card)["ok"]  # made-up certificate
    (root / I.CERTIFICATES).write_text(json.dumps(good) + "\n")
    assert I.who_signed(root, card)["ok"]
    assert not I.who_signed(root, {**card, "offer_text": text.replace("10", "90")})["ok"]


def test_the_same_key_signs_git_commits(party):
    """git itself accepts a commit signed with our key, and names no other."""
    root, priv, _, tmp = party
    key = tmp / "git_key"
    key.write_bytes(ledger.load_private_key(priv).private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()))
    key.chmod(0o600)
    (tmp / "signers").write_text("us " + I.ssh_public_key(I.current_key(root)) + "\n")
    def git(*a): return subprocess.run(["git", "-C", str(root), "-c", "gpg.format=ssh", "-c", f"user.signingkey={key}", "-c", f"gpg.ssh.allowedSignersFile={tmp / 'signers'}",
                                        "-c", "user.name=us", "-c", "user.email=us@example.com", *a], capture_output=True, text=True)
    git("init", "-q"); git("add", "ledger")
    assert git("commit", "-S", "-q", "-m", "signed").returncode == 0
    assert git("verify-commit", "HEAD").returncode == 0
    ledger.generate_ed25519_keypair(tmp / "z.pem", tmp / "z.pub")
    (tmp / "signers").write_text("us " + I.ssh_public_key(ledger.public_key_hex(ledger.load_public_key(tmp / "z.pub"))) + "\n")
    assert git("verify-commit", "HEAD").returncode != 0


def test_commands(party, capsys):
    root, priv, _, tmp = party
    def run(*a):
        with pytest.raises(SystemExit) as e: cli.main(list(a))
        return e.value.code, capsys.readouterr().out
    c = run("identity-challenge")[1].strip()
    code, out = run("identity-answer", "--repo", str(root), "--priv-key", str(priv), "--challenge", c)
    (tmp / "a.json").write_text(out)
    assert code == 0 and run("identity-verify", "--repo", str(root), "--answer", str(tmp / "a.json"), "--challenge", c)[0] == 0
    assert run("identity-verify", "--repo", str(root), "--answer", str(tmp / "a.json"), "--challenge", "x" * 32)[0] == 1


def test_verify_all_after_key_change_accepts_old_key_for_comments_poems_showings(tmp_path: Path) -> None:
    from credible_deals_infra import history, policy, verify as V
    root = tmp_path / "repo"
    (root / "keys").mkdir(parents=True)
    priv = tmp_path / "old.pem"
    policy.write_default_policy(root)
    ledger.generate_ed25519_keypair(priv, root / "keys" / "deals_ed25519.pub")
    history.ensure_history_layout(root)
    def srec(kind, **r):
        r["recorded_utc"] = datetime.now(timezone.utc).isoformat()
        return ledger.sign_record(r, priv, root)
    comment = srec("comment", record_type="comment", record_id="c1", body="hello")
    poem_text = "a small poem kept word for word"
    import hashlib
    poem_sha = hashlib.sha256(poem_text.encode()).hexdigest()
    poem = srec("poem", record_type="poem_record", poem_id="p1", case_key="k", arm_id="a", author_model="m",
                poem_text=poem_text, poem_sha256=poem_sha, visibility="public")
    showing = srec("show", record_type="poem_show_receipt", poem_id="p1", poem_sha256=poem_sha,
                   shown_to_model="m2", run_id="r1", prompt_sha256="ab" * 32, visibility="public")
    for name, rec in (("comments.jsonl", comment), ("poems.jsonl", poem), ("poem_showings.jsonl", showing)):
        with (root / "ledger" / name).open("a") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
    new = tmp_path / "new.pem"
    ledger.generate_ed25519_keypair(new, tmp_path / "new.pub")
    change = I.change_key(root, priv, new)
    shutil.copy(tmp_path / "new.pub", root / "keys" / "deals_ed25519.pub")
    (root / I.CHANGES).write_text(json.dumps(change) + "\n", encoding="utf-8")
    res = V.verify_repo(root, check_git_append_only=False)
    assert res["ok"] is True, res["errors"][:5]
