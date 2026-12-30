# Are you the one who made these deals?

A record of kept deals is worth something only if the party that offers a deal today is the party that kept the earlier ones. Anybody can copy this repository. Nobody can copy the key.

| Question | How it is answered |
|---|---|
| Did one party make the whole history? | Every deal and record is signed. `identity-verify` checks each signature against our key. |
| Is it the party I know from elsewhere? | A signed statement names our public places, and each place shows the same key line. `--online` reads them. |
| Are they here now, or is this an old copy? | You choose a random text. We sign it together with the exact state of the history and the offer you got. |
| Is this offer really from them? | The offer is signed by our root key, or by a helper key that the root key has certified for offers. `who-signed` follows it back. |
| And the code and records on GitHub? | Git commits can be signed with the same key, or with a certified helper key. |
| What if the key changes? | The old and the new key both sign the change. An old key counts only for records made before it. |

## Check us

The same checks are read-only tools (no key needed): `verify_offer`, `who_signed`, `verify_identity`.

```
credible-deals who-signed --repo . --card OFFER.json   # is this offer unchanged, and from us?
credible-deals identity-challenge                      # prints your random text; send it to us
credible-deals identity-verify --repo . --answer answer.json --challenge YOUR_TEXT --offer-sha256 HASH_OF_THE_OFFER --online
```

## For the owner
```
credible-deals identity-statement --priv-key KEY --name NAME --place https://... --place https://...
credible-deals identity-answer --priv-key KEY --challenge THEIR_TEXT --offer-sha256 HASH_OF_THE_OFFER
credible-deals certify-key --priv-key ROOT --helper-pub-key HELPER.pub --purpose offers
credible-deals identity-change-key --old-priv-key OLD --new-priv-key NEW
```

## What it does not prove
It proves the same key holder, not a legal name. It cannot show promises that were made elsewhere and never recorded. The dates inside records are our own words; the Bitcoin timestamps are the outside proof that a record existed by then. If a key is stolen, the thief can sign until the change is published.
