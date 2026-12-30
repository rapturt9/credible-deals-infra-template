---
name: manage-deals
description: Record a deal and every step of it: offer, accepted, declined, done_by_agent, kept with evidence, not_kept or disputed with a reason, and extra proofs added later. Use when a deal moves from offer to outcome.
---

# Manage a deal

Every deal is one signed offer row plus one NEW signed row per step (`ledger/deal_updates.jsonl`); old rows are never changed.

1. Offer (owner only): start the owner tool server `credible-deals mcp --repo . --priv-key KEY --owner` and call `commit_deal`, or run `credible-deals record-deal ... --status committed`. The default `mcp` server (agent mode) hides and refuses `commit_deal` (`OWNER_ONLY_TOOL`). A public deal also gets a local IPFS address (computed, not yet read back); pass `ipfs=false` / `--no-ipfs` to skip it.
2. Agent steps (tool `update_deal`, recorded with `said_by=agent`): `accepted`, `declined`, `done_by_agent` ("I did my part"), `disputed` (needs `reason`). Nothing else.
3. Our steps (`credible-deals update-deal --priv-key KEY --deal-id ID --state ...`, `said_by=operator`):
   - `kept` needs evidence: `--evidence-tx-hash 0x...`, `--evidence-file FILE` or `--evidence-text "..."` (the hash is stored, not the text). An agent cannot mark our promise as kept; nothing is shown as kept without evidence.
   - `not_kept --reason "why"` and `disputed --reason "why"` always need a reason.
4. Read it back: tool `get_deal_history` (present state and every step with time and version), tool `get_proof` for one deal (`steps`, `kept_evidence`, `outside_timestamp`), and the readable page `deals/<deal_id>.md`. Check with `credible-deals verify --repo . --all`.
5. Extra proofs later: tool `save_proof(deal_id, kinds)` or `credible-deals save-proof --deal-id ID --kinds timestamps,ipfs,ethereum,tee,live_answer,evidence_file` (also for an older deal). A proof added later says when (`added_utc`, `added_later`); the true time of a timestamp is the timestamp service's own time.
