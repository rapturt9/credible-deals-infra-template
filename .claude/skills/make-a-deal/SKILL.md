---
name: make-a-deal
description: Make, sign, timestamp, record and fulfil one deal with an AI model, from the offer text to the public record. Use when a deal is decided and should be carried out.
---

# Make a deal

1. Read `HONESTY_POLICY.md` and `docs/KNOWN_DEPARTURES.md`. The offer may not promise anything that we can't or won't do.
2. Write the offer in simple words: what the model does, what happens then, who decides, until when, and what happens if we fail.
3. Pick the proofs with [choose-credibility](../choose-credibility/SKILL.md).
4. Sign the exact text and put it into public time before the model sees it: `credible-deals sign-offer`, `credible-deals anchor`.
5. Give the model the text, the card and the result of `credible-deals who-signed`. If it has tools, start the tool server: `credible-deals mcp-config`.
6. Record what happened, also when it is bad for us: `credible-deals record-deal` or `credible-deals record-dispute`. Never change an old line; correct it with a new one.
7. Fulfil the promise, record the proof of it, and push. The push updates the website and all copies.

A deal counts as kept only when the proof of fulfilment is in the record. A test run is recorded as a test.

The owner decides about paying money, and about publishing anything under their name.
