"""Tamper checks for the verifier: policy digest pins and anchor coverage.

verify must fail when HONESTY_POLICY.md differs from its pinned digest (sidecar and
append-only changelog) and when a signed record's history claims an anchor that is
missing from proofs/anchors/. A record with no extra proofs is not an error and not a
warning: verify says plainly "no outside timestamp" for it.

Template copy: this test builds a fresh synthetic repository with a throwaway key,
one clearly-marked synthetic record (zero value, no payment) and a synthetic pending
OpenTimestamps bundle. It uses no real records, keys, proofs or signatures.
"""
from __future__ import annotations

import base64
import hashlib
import json
import shutil
from pathlib import Path

from credible_deals_infra import free_anchors, history, ledger, policy

SYNTHETIC_RECORD_ID = "synthetic-test-record-1"


def _synthetic_ots(digest_hex: str) -> bytes:
    """A structurally valid pending-calendar OTS proof for a synthetic digest (not a real timestamp)."""
    digest = bytes.fromhex(digest_hex)
    return (
        free_anchors.OTS_HEADER_MAGIC
        + free_anchors.OTS_MAJOR_VERSION
        + free_anchors.OTS_OP_SHA256
        + digest
        + b"\x00"
        + b"\x83\xdf\xe3\x0d\x2e\xf9\x0c\x8e"  # pending attestation tag
        + b"\x05synthetic-calendar"
    )


def _fixture_repo(tmp_path: Path, with_history: bool = True, with_anchors: bool = True) -> Path:
    repo = tmp_path / "repo"
    (repo / "keys").mkdir(parents=True)
    priv = tmp_path / "synthetic_key" / "deals_ed25519.pem"
    policy.write_default_policy(repo)
    ledger.generate_ed25519_keypair(priv, repo / "keys" / "deals_ed25519.pub")
    (repo / "KEY_POLICY.md").write_text(policy.render_key_policy(), encoding="utf-8")
    history.ensure_history_layout(repo)

    rec = {
        "record_type": "honored_deal",
        "deal_id": SYNTHETIC_RECORD_ID,
        "model": "synthetic-model",
        "amount_usdc": 0.0,
        "status": "honored",
        "visibility": "public",
        "terms": "SYNTHETIC FIXTURE: not a real deal, no payment.",
        "summary": "Synthetic fixture for verifier tests.",
        "recorded_utc": "2026-01-01T00:00:00+00:00",
    }
    signed = ledger.sign_record(rec, priv_path=priv, repo_root=repo)
    (repo / "ledger" / "honored_deals.jsonl").write_text(json.dumps(signed, sort_keys=True) + "\n", encoding="utf-8")

    if with_history:
        anchor_info = {
            "anchors": {"opentimestamps": {"calendars_accepted": ["synthetic-calendar"]}},
            "files": {
                "ots": f"{SYNTHETIC_RECORD_ID}.ots",
                "bundle": f"{SYNTHETIC_RECORD_ID}.anchor.json",
            },
        }
        history.write_immutable_history_file(
            repo,
            category="deals",
            record=signed,
            filename_stem=SYNTHETIC_RECORD_ID,
            anchor_info=anchor_info,
        )

    if with_anchors:
        anchors = repo / "proofs" / "anchors"
        anchors.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(f"synthetic-anchor-{SYNTHETIC_RECORD_ID}".encode()).hexdigest()
        ots = _synthetic_ots(digest)
        bundle = {
            "schema": "credible-deals-free-anchor-bundle-v1",
            "sha256": digest,
            "record_id": SYNTHETIC_RECORD_ID,
            "anchors": {
                "opentimestamps": {
                    "backend": "opentimestamps",
                    "ots_base64": base64.b64encode(ots).decode("ascii"),
                    "calendars_accepted": ["synthetic-calendar"],
                }
            },
        }
        (anchors / f"{SYNTHETIC_RECORD_ID}.anchor.json").write_text(json.dumps(bundle), encoding="utf-8")
        (anchors / f"{SYNTHETIC_RECORD_ID}.ots").write_bytes(ots)
    return repo


def _verify(repo: Path):
    from credible_deals_infra import verify
    return verify.verify_repo(repo, check_git_append_only=False, strict_lfs=False)


def test_untampered_copy_is_ok(tmp_path: Path) -> None:
    r = _verify(_fixture_repo(tmp_path))
    assert r["ok"] is True, r["errors"][:5]
    assert r["checks"]["policy"]["sidecar"] == "docs/HONESTY_POLICY_v0.0.1.sha256"
    assert r["checks"]["anchor_coverage"]["anchored"] == r["checks"]["anchor_coverage"]["signed_records"] > 0


def test_policy_word_change_fails_verify(tmp_path: Path) -> None:
    repo = _fixture_repo(tmp_path)
    p = repo / "HONESTY_POLICY.md"
    txt = p.read_text()
    assert "we commit to the following" in txt
    p.write_text(txt.replace("we commit to the following", "we commit to this", 1))
    r = _verify(repo)
    assert r["ok"] is False
    joined = "\n".join(r["errors"])
    assert "HONESTY_POLICY.md sha256" in joined
    assert "HONESTY_POLICY_v0.0.1.sha256" in joined or "sidecar" in joined
    assert "policy_changelog.jsonl" in joined


def test_policy_sidecar_tamper_fails_verify(tmp_path: Path) -> None:
    repo = _fixture_repo(tmp_path)
    sc = repo / "docs" / "HONESTY_POLICY_v0.0.1.sha256"
    sc.write_text("0" * 64 + "  HONESTY_POLICY.md\n")
    r = _verify(repo)
    assert r["ok"] is False
    assert any("pinned in docs/HONESTY_POLICY_v0.0.1.sha256" in e for e in r["errors"])


def test_deleted_anchors_fail_verify(tmp_path: Path) -> None:
    repo = _fixture_repo(tmp_path)
    shutil.rmtree(repo / "proofs" / "anchors")
    r = _verify(repo)
    assert r["ok"] is False
    assert any("anchor missing" in e for e in r["errors"]), r["errors"][:3]
    assert r["checks"]["anchor_coverage"]["ok"] is False


def test_missing_single_anchor_fails_verify(tmp_path: Path) -> None:
    repo = _fixture_repo(tmp_path)
    anchors = sorted((repo / "proofs" / "anchors").glob("*.anchor.json"))
    assert anchors
    victim = anchors[0]
    rid = victim.name[: -len(".anchor.json")]
    victim.unlink()
    r = _verify(repo)
    assert r["ok"] is False
    assert any("anchor missing" in e and rid in e for e in r["errors"]), r["errors"][:3]


def test_record_without_extra_proofs_says_no_outside_timestamp(tmp_path: Path) -> None:
    # No history/ and no proofs/anchors/ -> record never claimed an anchor (offline/example ledger).
    # Extra proofs are by choice: verify does not complain, it says "no outside timestamp".
    repo = _fixture_repo(tmp_path, with_history=False, with_anchors=False)
    r = _verify(repo)
    assert r["ok"] is True, r["errors"][:3]
    assert r["errors"] == [] and r["warnings"] == []
    cov = r["checks"]["anchor_coverage"]
    assert cov["ok"] is True and cov["warning_count"] == 0
    assert cov["no_outside_timestamp"] == [SYNTHETIC_RECORD_ID]
    assert cov["note"] == "no outside timestamp"
    assert r["checks"]["timestamps"]["note"] == "no outside timestamp"
    assert r["checks"]["timestamps"]["no_outside_timestamp"] == [SYNTHETIC_RECORD_ID]
