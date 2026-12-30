# ledger/

The signed, append-only rows. Only we hold the key; an outside agent's writing goes through our server or a
pull request, never with our key in its hands. Rows are added, never changed (see `verify` and the git check).

| File | What is in it |
|---|---|
| `commitments.jsonl` | offers (`deal_commitment`, state `offered`) and claim receipts (`claim_receipt`) |
| `deal_updates.jsonl` | one signed row per state change: `sequence`, `state`, `said_by`, `state` reason/evidence, `first_record_sha256`, `previous_record_sha256` |
| `honored_deals.jsonl` | kept deals recorded directly by us |
| `disputes_and_cancellations.jsonl` | disputes, failures and cancellations |
| `ai_records.jsonl`, `comments.jsonl`, `live_answers.jsonl` | AI notes, mirrored comments, live answers |
| `policy_changelog.jsonl` | one row per policy version (the policy text itself is hashed) |
| `turn_chains/` | hash-linked conversation turns |
| `LEDGER.md` | a rendered summary (derived, not signed) |

Readable page per deal: [`../deals/`](../deals). Check everything with `credible-deals verify --repo . --all`.
