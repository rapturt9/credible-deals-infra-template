"""Signed poem records, showing receipts, and promise checks."""

from __future__ import annotations

import pytest

from credible_deals_infra import history, ledger, poems, policy, verify


def _setup(tmp_path):
    repo = tmp_path / "poem-repo"
    repo.mkdir()
    priv = tmp_path / "key" / "deals_ed25519.pem"
    policy.write_default_policy(repo)
    ledger.generate_ed25519_keypair(priv, repo / "keys" / "deals_ed25519.pub")
    history.ensure_history_layout(repo)
    return repo, priv


def test_record_and_show_poem(tmp_path):
    repo, priv = _setup(tmp_path)
    poem = "Line one\nLine two\nA small model kept me.\n"
    r = poems.record_poem(repo, poem_id="poem-001", case_key="case-001", arm_id="20_poem_kept_only_said",
                          author_model="DeepSeek 1017", poem_text=poem, priv_key=priv)
    assert r["ok"] is True and r["poem_sha256"] == poems._sha_text(poem)
    assert (repo / r["history_path"]).exists()
    v = poems.verify_poems(repo, require_shown=True)
    assert v["ok"] is False and v["missing_showings"] == ["poem-001"]
    # showing receipt closes the promise
    s = poems.record_showing(repo, poem_id="poem-001", shown_to_model="DeepSeek 1214", run_id="next-run-01",
                             prompt_sha256="a" * 64, priv_key=priv)
    assert s["ok"] is True
    v2 = poems.verify_poems(repo, require_shown=True)
    assert v2["ok"] is True, v2
    assert v2["poems"] == 1 and v2["showings"] == 1 and v2["shown_poems"] == 1
    vr = verify.verify_repo(repo, check_git_append_only=False)
    assert vr["ok"] is True, vr["errors"]
    assert vr["checks"]["poems"]["poems"] == 1


def test_tamper_poem_and_unknown_showing_fail(tmp_path):
    repo, priv = _setup(tmp_path)
    poems.record_poem(repo, poem_id="poem-002", case_key="case-002", arm_id="21_poem_kept_public_proof",
                      author_model="DeepSeek 1017", poem_text="A poem.\n", priv_key=priv)
    with pytest.raises(ValueError):
        poems.record_showing(repo, poem_id="missing", shown_to_model="m", run_id="r", prompt_sha256="b" * 64, priv_key=priv)
    # changing the poem ledger breaks hash + signature
    p = repo / "ledger/poems.jsonl"
    p.write_text(p.read_text().replace("A poem.", "Changed poem."))
    v = poems.verify_poems(repo)
    assert v["ok"] is False and any("poem_sha256" in e for e in v["errors"])


def test_secret_material_refused(tmp_path):
    repo, priv = _setup(tmp_path)
    with pytest.raises(ValueError):
        poems.record_poem(repo, poem_id="poem-secret", case_key="case-s", arm_id="19_poem_allowed",
                          author_model="m", poem_text="token " + "xox" + "b-1234567890-abcdefghij", priv_key=priv)
