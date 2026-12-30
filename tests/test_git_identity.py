"""Informational check only: the template is for strangers; it never fails their e-mail address."""
from __future__ import annotations
import shutil, subprocess, warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NIB_NOREPLY = "13257684+rapturt9@users.noreply.github.com"


def test_git_identity_is_informational():
    if not (ROOT / ".git").exists() or not shutil.which("git"):
        return
    out = subprocess.run(["git", "-C", str(ROOT), "log", "--format=%ae%n%ce"], capture_output=True, text=True)
    if out.returncode != 0:
        return
    odd = [x for x in out.stdout.splitlines() if x.strip() and x != NIB_NOREPLY]
    if odd:
        warnings.warn("This is your own instance; commit e-mails are your choice (private addresses are not checked).")
