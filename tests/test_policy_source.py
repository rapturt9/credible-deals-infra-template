"""The one policy source text is repeated exactly everywhere; public repos start at 0.0.1."""
from __future__ import annotations
import hashlib, json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_SHA = "fb9114cf73c7237dad13b38834c82efe53575060daef626fc9b0434417ff3eaf"
VER = "0.0.1"
PRIOR = ""
REASON = "initial version 0.0.1; clean start"


def test_policy_text_and_all_pins_match_the_source():
    raw = (ROOT / "HONESTY_POLICY.md").read_bytes()
    text = raw.decode("utf-8")
    sha = hashlib.sha256(raw).hexdigest()
    assert sha == EXPECTED_SHA
    assert text.splitlines()[0] == f"# Honesty Policy ({VER})"
    assert "we commit to the following" in text
    assert (ROOT / "docs" / f"HONESTY_POLICY_v{VER}.sha256").read_text().split()[0] == sha
    iv = json.loads((ROOT / "infra_version.json").read_text())
    assert (iv["policy_version"], iv["policy_sha256"]) == (VER, sha)
    for rel in ("llms.txt", "site/index.html"):
        p = ROOT / rel
        if p.exists():
            assert sha in p.read_text(encoding="utf-8"), rel
    pp = ROOT / "credible_deals_infra" / "policy.py"
    if pp.exists():
        from credible_deals_infra import policy
        assert policy.DEFAULT_POLICY_VERSION == VER
        assert policy.DEFAULT_HONESTY_POLICY == text
        assert policy.parse_policy_version(text) == VER
    rows = [json.loads(l) for l in (ROOT / "ledger" / "policy_changelog.jsonl").read_text().splitlines() if l.strip()]
    last = rows[-1]
    assert last["prior_policy_sha256"] == PRIOR
    assert last["new_policy_version"] == VER
    assert last["new_policy_sha256"] == sha
    assert last["reason"] == REASON


def test_policy_history_page_and_no_public_earlier_policy_texts():
    assert not (ROOT / "docs" / "earlier drafts").exists()
    ph = (ROOT / "docs" / "POLICY_HISTORY.md").read_text(encoding="utf-8")
    assert "0.0.1" in ph and EXPECTED_SHA in ph and "2026-12-30" in ph
    assert "private archive" in ph
    assert "2.2.0" not in ph and "2.1.0" not in ph and "2.0.0" not in ph
    # ImpossibleBench is named calmly in README and Known issues, not in the 0.0.1 policy text.
    assert "ImpossibleBench" in (ROOT / "README.md").read_text(encoding="utf-8")
    assert "ImpossibleBench" in (ROOT / "docs" / "KNOWN_DEPARTURES.md").read_text(encoding="utf-8")
    assert "ImpossibleBench" not in (ROOT / "HONESTY_POLICY.md").read_text(encoding="utf-8")
