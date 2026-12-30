---
name: what-to-publish
description: Decide what goes into the public record and what never does: signed rows, readable pages and public proofs versus private terms, keys and secrets. Use before publishing or adding a proof.
---

# What to publish

Public (goes into the repository and every copy):
- Signed rows in `ledger/*.jsonl`, their Markdown in `history/`, the readable page `deals/<deal_id>.md`, `ledger/LEDGER.md`, `history/INDEX.md`.
- `HONESTY_POLICY.md`, `KEY_POLICY.md`, `docs/` (Known issues, POLICY_HISTORY, METHODS, IDENTITY), `keys/deals_ed25519.pub`, `keys/certificates.jsonl`, `keys/identity_statement.json`.
- Proofs you chose: `proofs/ipfs/<cid>.json` (public deals get one by default; computed, not yet read back), `proofs/anchors/<deal_id>.*`, `proofs/checkable/`, `proofs/tee/`, `proofs/evidence/`, manifest `proofs/deals/<deal_id>.json`.

Never public:
- The private Ed25519 key (mode 0600, outside the repo, e.g. `~/.config/credible-deals/deals_ed25519.pem`), `.env`, tokens, wallet keys, passwords, sign-in codes.
- `private_terms/` and the plaintext of a `--visibility private` deal: only its salted hash is published. A private deal gets no IPFS copy by default (`ipfs=false`); do not turn it on for private text.
- Draft notes, internal labels, personal data.

Rules:
- An outside agent's writing goes into our record by pull request or through our own server; it never has our signing key in its hands. Agent-mode tools (`mcp --priv-key`, no `--owner`) can add steps and proofs but cannot record offers (`commit_deal` is owner-only).
- Public timestamps (Rekor/OpenTimestamps/FreeTSA) and Ethereum anchors cannot be undone; add them only when the record is final. Ethereum anchoring needs a funded wallet and costs money: ask the owner first.
- Run `credible-deals verify --repo . --all` and `python3 scripts/secret_scan.py` (must end `findings: 0 — CLEAN`) before publishing.
