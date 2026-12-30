"""Fail if any current file names another version of ours in a policy or release context.

Exempt: signed historical records (ledger/, proofs/, history/, keys/), earlier policy texts
(docs/earlier drafts/), preregistration files (docs/prereg/, docs/PREREGISTRATION_RECORD.md),
the Known departures page that quotes old policy promises, generated copy manifests, and
unrelated third-party version strings documented in third-party_version_allowlist below.
"""
from __future__ import annotations
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CURRENT = (ROOT / "VERSION").read_text(encoding="utf-8").strip() if (ROOT / "VERSION").exists() else "0.0.1"
# Versions of ours that must not appear anywhere current (all known releases except current).
ALL_OUR_VERSIONS = ("0.0.1", "0.0.2", "0.1.0", "1.0.0", "2.0.0", "2.1.0", "2.2.0")
OTHERS = tuple(v for v in ALL_OUR_VERSIONS if v != CURRENT)
RX = re.compile(r"(?<![0-9A-Za-z.])v?(" + "|".join(re.escape(v) for v in OTHERS) + r")(?![0-9A-Za-z.])")
EXEMPT_DIRS = ("ledger", "proofs", "history", "keys", "tests", ".git", ".venv", "__pycache__", ".pytest_cache",
               "docs/earlier drafts", "docs/prereg", "docs/films")
EXEMPT_FILES = {"docs/KNOWN_DEPARTURES.md", "docs/PREREGISTRATION_RECORD.md",
                "PUBLIC_COPY_MANIFEST.json", "HASH_CHECK.json", "tests/test_version_guard.py", "tests/test_policy_source.py", "docs/POLICY_HISTORY.md"}
# Superseded policy hashes must not remain in any current file (u323/u327).
OLD_POLICY_HASHES = (
    "b8dae0438bb6eb57b6612abec239a72cbf26296d25f24be3d078c870545aad61",
    "0cd206ad51da35f2e6d1106c3a64b4eb0d756db2103acfe5612f7aa93765439f",
    "4386408b681c9c05188b9fbda8c81071298fd0253f35e1ea41dee0d41b2670f4",
    "54dc9da2e72755eb61e73ec0ebcf0902c8c6f96f34721a06aae1d3dc8212ddca",
    "de097a1a72ed6de63becdec4895950e5bc3dcf37dde29eca479fbfae6b4ff416",
)
# Lines that are third-party protocol/domain versions, not versions of ours.
THIRD_PARTY_ALLOW = {
    "credible_deals_infra/eas_attestation.py": ("keccak256(b\"1.0.0\")", "\"version\": \"1.0.0\""),
}
TEXT_SUFFIXES = {".md", ".txt", ".py", ".json", ".jsonl", ".toml", ".html", ".yml", ".yaml", ".sh", ".cfg", ".ini", ""}


def _exempt(rel: str) -> bool:
    parts = rel.split("/")
    if parts[0] in EXEMPT_DIRS:
        return True
    if any(rel.startswith(d + "/") for d in EXEMPT_DIRS):
        return True
    return rel in EXEMPT_FILES


def test_no_other_version_of_ours_in_current_files():
    bad = []
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(ROOT).as_posix()
        if _exempt(rel):
            continue
        if p.suffix.lower() not in TEXT_SUFFIXES and p.suffix != "":
            continue
        if p.stat().st_size > 2_000_000:
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for i, line in enumerate(text.splitlines(), 1):
            allow = THIRD_PARTY_ALLOW.get(rel, ())
            if any(a in line for a in allow):
                continue
            for m in RX.finditer(line):
                bad.append(f"{rel}:{i}: {m.group(0)}")
    assert not bad, "stale version of ours in current files:\n" + "\n".join(bad[:40])


def test_current_version_is_0_0_1():
    hdr = (ROOT / "HONESTY_POLICY.md").read_text(encoding="utf-8").splitlines()[0]
    assert hdr == f"# Honesty Policy ({CURRENT})"
    assert (ROOT / "docs" / f"HONESTY_POLICY_v{CURRENT}.sha256").exists()


def test_no_superseded_policy_hash_in_current_files():
    bad = []
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file(): continue
        rel = p.relative_to(ROOT).as_posix()
        if _exempt(rel): continue
        if p.suffix.lower() not in TEXT_SUFFIXES and p.suffix != "": continue
        try: text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError): continue
        for h in OLD_POLICY_HASHES:
            if h in text: bad.append(f"{rel}: superseded policy hash {h[:12]}...")
    assert not bad, "\n".join(bad[:20])
