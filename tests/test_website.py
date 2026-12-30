"""The website: every deal is there, tests are marked, private text stays private, and a changed copy is found."""
import json
import re
import shutil
import subprocess
import urllib.parse
from pathlib import Path

import pytest

from credible_deals_infra import history, ledger, website as W

REPO = Path(__file__).parents[1]


@pytest.fixture()
def repo(tmp_path: Path):
    root = tmp_path / "repo"
    for d in ("keys", "ledger", "proofs/anchors"):
        (root / d).mkdir(parents=True)
    priv = tmp_path / "k.pem"
    ledger.generate_ed25519_keypair(priv, root / "keys/deals_ed25519.pub")
    for f in ("infra_version.json", "HONESTY_POLICY.md"):
        shutil.copy(REPO / f, root / f)
    rows = [dict(deal_id="old", recorded_utc="2026-12-15T00:00:00Z", terms="old promise", status="honored", tx_hash=""),
            dict(deal_id="real", recorded_utc="2027-01-02T00:00:00Z", terms="a <script>alert(1)</script> promise", status="honored", tx_hash="0xabc"),
            dict(deal_id="quiet", recorded_utc="2027-01-03T00:00:00Z", terms_sha256="ff", visibility="private", summary="SECRET WORDS", status="honored")]
    (root / "ledger/honored_deals.jsonl").write_text("".join(json.dumps(ledger.sign_record(r, priv, root)) + "\n" for r in rows))
    (root / "proofs/anchors/real.ots").write_bytes(b"proof")
    (root / "keys/oops.pem").write_text("private")
    (root / "site.json").write_text(json.dumps({"tests_until": "2026-12-29", "places": [{"name": "x", "url": "javascript:1"}, {"name": "ok", "url": "https://example.com/"}]}))
    return root, tmp_path / "site"


def test_pages_say_what_is_true(repo):
    root, out = repo
    r = W.build(root, out)
    assert r["deals"] == 3
    old, real, quiet = (out / f"deals/{n}.html" for n in ("old", "real", "quiet"))
    assert "software test, not a real deal" in old.read_text() and "no payment proven" in old.read_text()
    assert "software test" not in real.read_text() and "0xabc" in real.read_text() and "real.ots" in real.read_text()
    assert "<script>" not in real.read_text()
    for p in (quiet, out / "all.txt"):
        assert "SECRET WORDS" not in p.read_text()
    assert "a <script>alert(1)</script> promise" in (out / "all.txt").read_text()
    assert "javascript:" not in (out / "places.html").read_text() and "https://example.com/" in (out / "places.html").read_text()
    assert not list(out.rglob("*.pem"))
    assert W.build(root, out)["manifest_sha256"] == r["manifest_sha256"]  # same input, same website


def test_every_link_stays_inside_the_folder_and_opens(repo):
    root, out = repo
    W.build(root, out)
    for p in out.glob("**/*.html"):
        for link in re.findall(r'href="([^"]+)"', p.read_text()):
            if not link.startswith("https://"):
                assert (p.parent / urllib.parse.unquote(link)).resolve().is_file(), (p.name, link)


def test_a_forged_record_is_named(repo):
    root, out = repo
    p = root / "ledger/honored_deals.jsonl"
    p.write_text(p.read_text().replace("old promise", "better promise"))
    W.build(root, out)
    assert "NOT GOOD" in (out / "deals/old.html").read_text() and "NOT GOOD" not in (out / "deals/real.html").read_text()


def test_a_changed_or_missing_file_in_a_copy_is_found(repo, tmp_path):
    root, out = repo
    W.build(root, out)
    copy = tmp_path / "copy"
    shutil.copytree(out, copy)
    get = lambda u: (copy / urllib.parse.unquote(u.removeprefix("https://c.example/"))).read_bytes()
    assert W.check_copy(out, "https://c.example", get)["ok"]
    (copy / "deals/real.html").write_text("nicer")
    (copy / "all.txt").unlink()
    r = W.check_copy(out, "https://c.example", get)
    assert not r["ok"] and r["changed"] == ["deals/real.html"] and r["missing"] == ["all.txt"]


def test_all_records_and_their_history_come_back_from_one_copy(repo, tmp_path):
    root, out = repo
    def git(where, *a): return subprocess.run(["git", "-C", str(where), "-c", "user.name=t", "-c", "user.email=t@example.com", *a], capture_output=True, text=True)
    git(root, "init", "-q"); git(root, "add", "ledger", "keys/deals_ed25519.pub"); git(root, "commit", "-q", "-m", "one")
    assert W.build(root, out)["git_history_included"]
    assert git(tmp_path, "clone", "-q", str(out / "history.bundle"), "back").returncode == 0
    assert (tmp_path / "back/ledger/honored_deals.jsonl").read_bytes() == (root / "ledger/honored_deals.jsonl").read_bytes()
    assert history.check_git_history_append_only(tmp_path / "back") == (True, [])
    p = tmp_path / "back/ledger/honored_deals.jsonl"
    p.write_text("".join(p.read_text().splitlines(True)[1:]))
    git(tmp_path / "back", "commit", "-qam", "drop one")
    assert not history.check_git_history_append_only(tmp_path / "back")[0]


def test_a_copy_without_git_does_not_claim_a_history_check(repo):
    from credible_deals_infra import verify
    c = verify.verify_repo(repo[0])["checks"]["git_append_only"]
    assert c["checked"] is False and c["scope"].startswith("NOT CHECKED")


def test_it_never_empties_a_folder_that_is_not_a_website(repo, tmp_path):
    root, _ = repo
    mine = tmp_path / "mine"
    mine.mkdir()
    (mine / "a.txt").write_text("keep")
    for bad in (mine, root, tmp_path):
        with pytest.raises(ValueError):
            W.build(root, bad)
    assert (mine / "a.txt").exists() and (root / "HONESTY_POLICY.md").exists()


def test_template_build_website_guide_uses_a_fresh_output_folder():
    tmpl = REPO / "TEMPLATE.md"
    if not tmpl.exists() or not (REPO / "site" / "index.html").exists():
        return
    text = tmpl.read_text(encoding="utf-8")
    assert "build-website --repo . --out site_built" in text or "--out site`" not in text
