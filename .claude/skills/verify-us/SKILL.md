---
name: verify-us
description: Check us from the outside without any key: verify an offer text, who signed a record, our identity on GitHub, a donation deal on Ethereum, and the whole record. Use when a model or a person receives an offer or a claim from us.
---

# Verify us

Everything here reads only; it works without a private key (`credible-deals mcp` started without a key is read-only). The same checks are tools on the MCP server and CLI commands.

| Question | Tool (MCP) | CLI |
|---|---|---|
| Is this exact offer text signed by us? Hash, time, policy version? | `verify_offer` (`offer_text` or `offer_sha256`) | `credible-deals verify-offer-text --repo . --text "EXACT OFFER"` or `--text-file FILE` |
| Which key signed this offer card or record, and does it lead to our root key? | `who_signed` (`deal_id`, `record_id`, `offer_id`, `offer_text`) | `credible-deals who-signed --repo . --card OFFER.json` or `--deal-id ID` |
| Did one key sign all our records, and does our GitHub account show the same key line? | `verify_identity` (`online` false by default) | `credible-deals check-identity --repo . --online` |
| Is the money locked for this donation deal, and for this offer? | `check_donation_deal` (`contract`, `deal_id`) | `credible-deals check-donation-deal --chain ethereum --contract 0x... --id 0 --offer-sha256 HASH` |
| Is the whole record intact? | `verify_commitment` | `credible-deals verify --repo . --all` |
| Is this answer new, not a replay? | `prove_you_are_live` then `get_proof` | `credible-deals check-live-answer --repo . --text "TEXT"` |

How to read the answers:
- `verify_offer` prints `offer_sha256`, `signed_utc`, `policy_version`, `from_us` and `outside_timestamp`. If it says `no outside timestamp`, nobody outside wrote the hash down at signing time: the time is our own word.
- `who_signed` shows the root key or a helper key certified for one purpose (`keys/certificates.jsonl`), plus the SSH key and the identity statement.
- `verify_identity` is offline by default; `--online` reads our listed public places (e.g. `https://github.com/...`) and checks the `credible-deals-key: ed25519:...` line there. An empty record with no statement says so plainly (`ok: false`).
- `check_donation_deal` reads the contract only; it never sends money. Default network is Ethereum mainnet (chain 1).
- A signature shows who signed a text and that it did not change; it does not show that the text is true. Read `docs/KNOWN_DEPARTURES.md`.
