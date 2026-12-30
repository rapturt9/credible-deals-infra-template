---
name: update-instance
description: Update an instance repository to a newer template release in one step: the policy number follows the release, one signed policy_changelog row is added, and old deals keep their old version. Use when a newer template tag exists.
---

# Update an instance

The template release number and the policy number are the same number. One command raises it everywhere and records it.

```bash
export CREDIBLE_DEALS_PRIV_KEY=/secure/place/deals_ed25519.pem   # the owner key, outside the repo
python3 scripts/update_from_template.py --repo . --template TEMPLATE_URL --from-tag vOLD --to-tag vNEW
# or pass the key directly: --priv-key /secure/place/deals_ed25519.pem
```

What it does:
- Takes only program/tests/scripts/contracts changes between the two template tags; your records, keys, proofs, docs, site, README, llms.txt and `infra_version.json` stay yours (hash-checked unchanged).
- Raises the policy number in the `HONESTY_POLICY.md` heading, `docs/HONESTY_POLICY_v<new>.sha256` (the old sidecar is removed), `credible_deals_infra/policy.py` (`DEFAULT_POLICY_VERSION` and the embedded text), `infra_version.json`, `docs/policy/README.md`, `docs/POLICY_HISTORY.md`, `llms.txt`, `site/index.html` and current test pins.
- Appends ONE signed `ledger/policy_changelog.jsonl` row with the owner key: reason `text unchanged, number follows release <new>`, prior = old policy sha, new = new sha.
- Old deals keep their old `infra_version` / `policy_version`; signed rows are never rewritten.

Fail-closed: without the owner key (no `--priv-key`, no `CREDIBLE_DEALS_PRIV_KEY`, no `~/.config/credible-deals/deals_ed25519.pem`) it prints `STOP: ...` and changes nothing. It also stops before changing anything if the key does not match `keys/deals_ed25519.pub` or if the policy text differs from the template's (apart from its number).

After the update: `credible-deals verify --repo . --all`, `python3 -m pytest -q`, `python3 scripts/what_was_done.py --repo .` (old and new deals show their own versions), then push.
