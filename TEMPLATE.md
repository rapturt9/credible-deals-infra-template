# TEMPLATE: start your own deals repository

This folder is the **empty credible-deals-infra template**. It has the program, tests, docs, contracts and
scripts, with **empty ledgers and history**, **no keys**, **no proofs** and **zero deals**. **No real deal was
paid here.** You will generate your own key and publish your own record under your own repository URL.

Everything below is fail-closed: if a key already exists, `scripts/setup_template.sh` refuses to overwrite it.

## 1. Clone and install

```bash
git clone YOUR_REPO_URL my-deals
cd my-deals
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

Python 3.11 or 3.12 (3.10 or newer; tested on 3.12) and git are required. On a Mac with an Intel Python, `cryptography` has no prebuilt wheel; use an arm64 Python (tested: Python 3.12 on arm64) or another Python version that has a wheel. Optional extras: `pip install -e ".[inspect]"` for the Inspect AI
adapter, and the `ipfs`, `ots` and Foundry (`forge`/`anvil`/`cast`) programs for the optional tests that skip
when those programs are missing.

## 2. Generate YOUR key and initialise

```bash
scripts/setup_template.sh
```

What it does (exact commands if you prefer to run them yourself):

```bash
credible-deals init . --priv-key "$HOME/.config/credible-deals/deals_ed25519.pem"
```

- Creates `keys/deals_ed25519.pub` (safe to commit) and a private key **outside** the repository at
  `~/.config/credible-deals/deals_ed25519.pem` (mode 0600; override with `CREDIBLE_DEALS_PRIV_KEY=/safe/path`).
- Keeps the ledgers empty; writes `KEY_POLICY.md` with your public key and refreshes `infra_version.json`.
- Never commit a private key, `.env`, or `private_terms/` (`.gitignore` already ignores them).
- If you already have a key you want to use, pass its path:

```bash
credible-deals init . --priv-key /secure/place/deals_ed25519.pem
```

**Never reuse someone else's key or copy another repository's records.** If you imported a repo with records,
verify them with `credible-deals verify --repo . --all` and keep the key that signed them.

## 3. Configure your record repository, branch and URLs

1. Choose your repository (for example `https://github.com/YOUR_NAME/YOUR_REPO`) and branch (default `main`).
   This commit includes your public key (`keys/deals_ed25519.pub`), `KEY_POLICY.md` and `infra_version.json`
   written by `scripts/setup_template.sh` in step 2:

```bash
git remote -v                                  # check where origin points
git branch -M main                             # keep the template's branch name if you prefer
git add -A && git commit -m "Initialize my empty deals repository"
git push -u origin main
```

If you ran `scripts/setup_template.sh` after that first commit, commit the key files once more and push:

```bash
git add keys/deals_ed25519.pub KEY_POLICY.md infra_version.json
git commit -m "Add my public key"
git push
```

2. Create an optional `site.json` for your website and copies (not required to record deals):

```json
{
  "title": "My deals with AI models",
  "repo": "https://github.com/YOUR_NAME/YOUR_REPO",
  "website": "https://YOUR_NAME.github.io/YOUR_REPO/",
  "notice": "No deal has been paid yet.",
  "public": false,
  "places": []
}
```

Keep `"public": false` until your records and key are ready. The copies workflow sends nothing public while
`public` is not `true`; secrets (if you configure any) stay in GitHub repository secrets.

## 4. Run the checks

```bash
credible-deals verify --repo . --all     # should be ok: true with zero records
python3 -m pytest -q                     # some tests skip without optional packages/programs
bash examples/run_example_deal.sh        # synthetic deal in a temp folder; ends "== example done: ok =="
python3 scripts/secret_scan.py           # must end "findings: 0 — CLEAN"
```

Expected on a fresh setup: `verify --all` is `ok: true` with empty ledgers. A deal without extra proofs is not
an error: `verify` says `no outside timestamp` for it. `pytest` runs the full suite against synthetic temporary
repositories; it never reads your personal records.

## 5. Record your first deal and publish YOUR record

```bash
credible-deals sign-offer --help
credible-deals record-deal --repo . --priv-key "$HOME/.config/credible-deals/deals_ed25519.pem" \
  --deal-id deal-001 --model YOUR_MODEL --amount-usdc 0 --status committed \
  --terms "EXACT offer text shown to the model" --visibility public
```

After the promise is kept or broken, add a new record (`record-deal --status honored` with `--evidence-tx-hash` or
`--evidence-file`/`--evidence-text`, or `record-dispute`). `update-deal --deal-id ID --state accepted|declined|done_by_agent|kept|not_kept|disputed`
appends a new signed step (kept only from you, with evidence; not_kept needs `--reason`); each deal gets a readable
page in `deals/`. A public deal also gets a local IPFS address (`ipfs_cid`, computed, not yet read back) unless `--no-ipfs`;
a private deal gets none. Timestamps and other extra proofs are off by default: `save-proof --deal-id ID --kinds timestamps,ipfs,...`
adds them, also later. Offers through the tool server need the owner server (`credible-deals mcp --priv-key KEY --owner`);
the default agent server refuses `commit_deal`. Never edit an old record; add a correction. Rebuild the readable site with
`credible-deals build-website --repo . --out site_built` (use a new output folder; the shipped `site/index.html` is a starter page, not a built website).

To publish your own record, commit and push your repository, then enable copies as described in
[`docs/METHODS.md`](docs/METHODS.md) and the `set-up-copies` skill. Do not point other people at our
records: your records, key and URLs are yours.

## 6. Before you go public

- Run `credible-deals verify --repo . --all` and `python3 -m pytest -q`; both must pass.
- Run `python3 scripts/secret_scan.py` (it must end `findings: 0 — CLEAN`).
- Fill in [`docs/KNOWN_DEPARTURES.md`](docs/KNOWN_DEPARTURES.md) honestly with any place your record does not
  meet `HONESTY_POLICY.md`.
- Do not commit private keys, `private_terms/`, logs, `.env`, or bucket/cloud credentials.

## 7. Updating your repository to a newer template tag

When a newer template release tag exists (for example `v1.1.0`), run from your repository root:

```bash
git fetch --tags
python3 scripts/update_from_template.py --repo . --template YOUR_TEMPLATE_REMOTE_URL --from-tag OLD_TAG --to-tag NEW_TAG
```

It applies only program, tests, scripts, contracts and workflow changes between the two tags and keeps your
keys, policy, records, proofs, docs, README and `infra_version.json`. It is fail-closed: it exits non-zero if
any ledger, history, proof or key file would change.

If you are starting from a tag of our public copy that already holds records (not the empty template), bring
your records in from the public copy with the hash check:

```bash
python3 scripts/bring_in_our_records.py <public-copy> . v0.0.1 <template-commit>
```

It copies `ledger/`, `history/`, `proofs/`, `keys/`, `docs/`, `README.md`, `KEY_POLICY.md`,
`HONESTY_POLICY.md`, `llms.txt`, `PUBLIC_COPY_MANIFEST.json` and `infra_version.json`, removes the empty-template
placeholders, and writes `HASH_CHECK.json` with every copied file's SHA-256 (it refuses anything that looks like
a private key).
