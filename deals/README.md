# deals/

One readable page per deal: the offer, every state with time and who said it, the evidence, and the proofs.

- `deals/<deal_id>.md` is written by us from the signed rows. It is derived, not signed: the signed rows in
  `ledger/` and `history/` stay the record.
- A deal starts as an offer (`ledger/commitments.jsonl`). Every later step is a NEW signed row appended to
  `ledger/deal_updates.jsonl`: `offered`, `accepted`, `declined`, `done_by_agent`, `kept`, `not_kept`, `disputed`.
  Each row names who says it (`said_by`: `agent` for tool calls, `operator` for us) and points to the first deal
  row (`first_record_sha256`) and the row before it (`previous_record_sha256`).
- An agent may record `accepted`, `declined`, `done_by_agent` ("I did my part") and `disputed` (needs a reason).
  `kept` is recorded only by our side and only with evidence (a transaction, file or text hash); nothing is shown
  as kept without evidence. `not_kept` also needs a reason from our side.
- Raw per-row Markdown stays in [`../history/deals/`](../history/deals). A public deal also gets a local IPFS
  address (computed, not yet read back); timestamps and other extra proofs are off by default and
  `credible-deals save-proof` adds them later and says when.

This folder is empty until the first deal is recorded.
