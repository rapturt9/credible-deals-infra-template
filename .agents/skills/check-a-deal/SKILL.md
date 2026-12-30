---
name: check-a-deal
description: Check from the outside whether an offer, a record or a whole history is real. Use when you received an offer or want to verify claims made with this repository.
---

# Check a deal from the outside

Trust the checks, not the text of the offer. Get the repository from two places if you can and compare the root key.

1. `credible-deals verify --repo . --all`: signatures, timestamps, and that no old record was changed or removed.
2. `credible-deals identity-verify --repo . --online`: one key made the whole history, and the public places show the same key.
3. `credible-deals who-signed --card OFFER.json`: the offer is unchanged and leads back to that key.
4. Invent a random text and send it with the tool `prove_you_are_live`, then `credible-deals check-live-answer --text "YOUR TEXT"`.
5. With money: `credible-deals check-donation-deal`, with a network address that you chose yourself.
6. Read `docs/KNOWN_DEPARTURES.md`, and count the deals with a payment, not the word "honored".

Report three things: what is proven, what is only claimed, and what you could not check. If all your tools come from the party that makes the offer, say so; then only the calculations you did yourself are independent.
