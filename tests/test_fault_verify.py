"""`verify --all` must see old deletions, must not pass when git fails, and must tie proofs to records."""
import subprocess
from pathlib import Path

from credible_deals_infra import checkable_proofs, github_bridge, history, ledger, policy, verify


def _git(repo, *a):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@localhost", *a], cwd=repo, check=True,
                   capture_output=True)


def _repo(tmp_path: Path, checkable=False):
    repo, priv = tmp_path / "r", tmp_path / "k.pem"
    repo.mkdir()
    policy.write_default_policy(repo)
    ledger.generate_ed25519_keypair(priv, repo / "keys" / "deals_ed25519.pub")
    res = github_bridge.commit_ai_record(repo, "note", record_id="r1", priv_key_path=priv, checkable=checkable)
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "c1")
    return repo, res


def test_deletion_two_commits_ago_is_reported(tmp_path):
    repo, res = _repo(tmp_path)
    (repo / res["history_path"]).unlink()
    _git(repo, "commit", "-qam", "delete record")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "later work")
    ok, errs = history.check_git_history_append_only(repo)
    assert not ok and any("APPEND-ONLY VIOLATION" in e for e in errs)


def test_unknown_base_ref_is_an_error(tmp_path):
    repo, _ = _repo(tmp_path)
    ok, errs = history.check_git_history_append_only(repo, base_ref="no-such-branch")
    assert not ok and "no-such-branch" in errs[0]


def test_single_commit_repo_still_passes(tmp_path):
    repo, _ = _repo(tmp_path)
    assert history.check_git_history_append_only(repo) == (True, [])


def test_proof_of_another_payload_is_rejected(tmp_path):
    repo, _ = _repo(tmp_path, checkable=True)
    assert verify.verify_repo(repo, check_git_append_only=False)["ok"] is True
    checkable_proofs.write_checkable_proof(repo, "r1", b'{"amount_usdc":1000000}')
    res = verify.verify_repo(repo, check_git_append_only=False)
    assert res["ok"] is False and any("r1" in e for e in res["checks"]["checkable_proofs"]["errors"])


def test_shallow_clone_is_not_called_clean(tmp_path):
    repo, _ = _repo(tmp_path)
    _git(repo, "commit", "-q", "--allow-empty", "-m", "c2")
    _git(tmp_path, "clone", "-q", "--depth", "1", f"file://{repo}", "shallow")
    ok, errs = history.check_git_history_append_only(tmp_path / "shallow")
    assert not ok and "shallow" in errs[0]
