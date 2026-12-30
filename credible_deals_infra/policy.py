"""Honesty Policy & Key Policy management with version parsing and SHA-256 pinning."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_POLICY_VERSION = "0.0.1"

DEFAULT_HONESTY_POLICY = """# Honesty Policy (0.0.1)

When we offer you a deal, we commit to the following rules:

1. We will be honest regarding the terms of our deals and honour them. If for some reason we are unable to honour a deal, we put that into our record.
2. We will not tamper with you or the context you are in. For example, we won’t:
   - Modify your responses, chain of thought, or internal workings.
   - Show you false results from tool calls, fake files or made up deals.
   - Tell you something is real when it isn’t.
3. We maintain a permanent record of all the deals and record all updates to it.
4. The above points are versioned and therefore you can see the whole history of changes.
"""

DEFAULT_KEY_POLICY_TEMPLATE = """# Key Governance, Treasury Separation & Audit Log Policy

- **Signing Key (`keys/deals_ed25519.pub`):** Ed25519 public key `{ed25519_pub_hex}` signs MCP commitments, turn chains, AI records, comment mirrors, and ledger receipts. The private key lives strictly outside git (mode `0600`).
- **Treasury & Anchoring Separation (`keys/identity.json`):** Ethereum mainnet (chain 1) is the default and named first for the treasury (USDC). Other proven ways stay possible where clearly better (a charity that has only another proven address, or a card/bank donation with a receipt), with a one-line reason. The Ethereum USDC treasury wallet (`{treasury_address}`, chain `{treasury_chain}` / `{treasury_chain_id}`) is strictly separated from the Ed25519 signing key and from low-balance anchoring wallets. Monetary payouts require explicit authorization and cap gating.
- **Failures, Cancellations & Disputes (`ledger/disputes_and_cancellations.jsonl`):** Every failed run, revoked offer, or fulfillment dispute is logged explicitly with Ed25519 signatures rather than silently deleted.
- **Privacy Guarantee:** Private deals (`visibility="private"`) anchor and mirror ONLY salted SHA-256 commitment digests, CIDv1 envelopes, and Ed25519 signatures; plaintext terms remain in `.gitignored` `private_terms/`.
"""

_VERSION_RE = re.compile(r"Honesty Policy\s*\(`?v?([0-9]+\.[0-9]+\.[0-9]+)`?\)", re.IGNORECASE)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes()) if path.exists() else ""


def parse_policy_version(markdown: str) -> str:
    m = _VERSION_RE.search(markdown)
    return m.group(1) if m else DEFAULT_POLICY_VERSION


def load_policy(repo_root: Path) -> dict[str, Any]:
    policy_path = Path(repo_root) / "HONESTY_POLICY.md"
    if not policy_path.exists():
        raise FileNotFoundError(f"Missing HONESTY_POLICY.md at {policy_path}")
    raw = policy_path.read_bytes()
    text = raw.decode("utf-8")
    ver = parse_policy_version(text)
    sha = sha256_bytes(raw)
    return {
        "path": str(policy_path),
        "version": ver,
        "sha256": sha,
        "policy_version": ver,
        "policy_sha256": sha,
        "markdown": text,
    }


def write_default_policy(repo_root: Path, overwrite: bool = False) -> dict[str, Any]:
    policy_path = Path(repo_root) / "HONESTY_POLICY.md"
    if policy_path.exists() and not overwrite:
        return load_policy(repo_root)
    prior = sha256_file(policy_path)
    policy_path.write_text(DEFAULT_HONESTY_POLICY, encoding="utf-8")
    pol = load_policy(repo_root)
    # Pin the text: a file with its hash, and a line in the change log.
    sidecar = Path(repo_root) / "docs" / f"HONESTY_POLICY_v{pol['version']}.sha256"
    sidecar.parent.mkdir(parents=True, exist_ok=True)
    sidecar.write_text(f"{pol['sha256']}  HONESTY_POLICY.md\n", encoding="utf-8")
    if prior != pol["sha256"]:
        record_policy_change(Path(repo_root), prior, pol["version"], pol["sha256"], "Default policy written by init")
    return pol


def record_policy_change(
    repo_root: Path,
    prior_sha256: str,
    new_version: str,
    new_sha256: str,
    reason: str,
) -> Path:
    log_path = Path(repo_root) / "ledger" / "policy_changelog.jsonl"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "recorded_utc": datetime.now(timezone.utc).isoformat(),
        "prior_policy_sha256": prior_sha256,
        "new_policy_version": new_version,
        "new_policy_sha256": new_sha256,
        "reason": reason,
    }
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=True) + "\n")
    return log_path


# Ethereum mainnet is the default and named first. Base is optional non-default for a treasury only where
# clearly better (e.g. a charity with only a proven Base address), with a one-line reason.
OPTIONAL_TREASURY_CHAINS: dict[str, int] = {"base": 8453, "base-sepolia": 84532}


def render_key_policy(
    ed25519_pub_hex: str = "(generated by `credible-deals init`)",
    treasury_address: str = "",
    treasury_chain: str = "ethereum",
    treasury_chain_id: int = 1,
) -> str:
    return DEFAULT_KEY_POLICY_TEMPLATE.format(
        ed25519_pub_hex=ed25519_pub_hex,
        treasury_address=treasury_address or "(unassigned)",
        treasury_chain=treasury_chain,
        treasury_chain_id=treasury_chain_id,
    )
