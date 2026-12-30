# All methods, how to set up each, and where the template stands

This page is a setup checklist for your own repository. Version 0.0.1 uses only free methods by default.
Tick a box only after you ran the check on **your own records**, not only in the test suite.

**Set up first, once:**
```bash
pip install -e ".[dev]"
scripts/setup_template.sh
credible-deals verify --repo . --all
```

## 1. Who we are

| Done | Method | What it proves | Setup |
|---|---|---|---|
| [ ] | One root key (Ed25519) | One party signed every deal and record | Made by `credible-deals init` / `scripts/setup_template.sh`. Keep the private key outside the repository. |
| [ ] | Fresh answer to a random text | You hold the key now; nobody replays an old answer | Checker: `credible-deals identity-challenge`. You: `credible-deals identity-answer`. Checker: `credible-deals identity-verify`. |
| [ ] | Signed statement with your public places | GitHub, your website and other places show the same key | Owner runs `credible-deals identity-statement` once and puts the printed line on each place. |
| [ ] | Certificates for helper keys | A server can sign offers without holding the root key | Owner runs `credible-deals certify-key --purpose offers`. |
| [ ] | Signed git commits | Each change on GitHub is by the same party | `credible-deals certify-key --purpose git-commits` prints the line for GitHub under Settings, SSH keys, Signing key. |

## 2. The offer and the record

| Done | Method | What it proves | Setup |
|---|---|---|---|
| [ ] | Honesty policy with a fixed hash | The policy was not changed quietly | Comes with the template; `credible-deals verify` checks it. |
| [ ] | Signed offer | The exact offer text is from you; the model reads the text and its proof together | `credible-deals sign-offer`, then the model or its tool runs `credible-deals who-signed`. |
| [ ] | Signed records of kept, failed and disputed promises | You cannot deny what happened | `credible-deals record-deal`, `credible-deals record-dispute` |
| [ ] | Signed state steps and who says what | Old rows are never changed; each step names who said it and points at the first deal row | `credible-deals update-deal --deal-id ID --state accepted` (or the `update_deal` tool; tool calls are recorded as `said_by=agent`). `kept` only from our side with evidence (`--evidence-tx-hash`, `--evidence-file`, `--evidence-text`); `not_kept` and `disputed` need `--reason`. Offers are recorded by the owner server (`credible-deals mcp --priv-key KEY --owner`, `commit_deal`); the default agent server refuses `commit_deal`. Readable page per deal in `deals/`. |
| [ ] | Check an offer or identity without a key | A stranger can check our offer text, our key and our identity without holding any key | `credible-deals verify-offer-text --text ...`, `credible-deals who-signed --deal-id ID` (or `--card`), `credible-deals check-identity`, `credible-deals check-donation-deal`; the same as read-only tool calls |
| [ ] | Poems and texts kept word for word | You kept the text and showed it to later models | `credible-deals record-poem`, `credible-deals record-poem-showing`. |
| [ ] | Append-only history | No old record was changed or removed | `credible-deals verify --repo . --all`, run it on every push and every day |
| [ ] | Calculation step by step | A model without tools can redo the hash and the signature check | `record-deal --checkable-proofs`; files go in `proofs/checkable/` and are linked from each page. |

## 3. Time

| Done | Method | What it proves | Setup |
|---|---|---|---|
| [ ] | OpenTimestamps | The record existed before a named Bitcoin block | `credible-deals anchor FILE_OR_STRING`, `record-deal --free-anchor`, or later `credible-deals save-proof --deal-id ID --kinds timestamps`, no account. Extra proofs are off by default; a proof added later says when (`added_utc`, `added_later`). |
| [ ] | FreeTSA | A second service wrote down the time | Same command, no account. |
| [ ] | Rekor | A public log that others also use | Same command, no account. |
| [ ] | The model's own random text, saved on GitHub | The answer was made during this conversation and is not a replay | `credible-deals live-answer --push`, or the tool `prove_you_are_live` with `CREDIBLE_DEALS_PUSH=1`. Check: `credible-deals check-live-answer`. |

## 4. The same records in many places

Each push checks all records, builds the website, sends it to every place that is set up, and reads each copy
back (`.github/workflows/copies.yml`). No own server is needed. The skill
[set-up-copies](../.agents/skills/set-up-copies/SKILL.md) does it step by step.

| Done | Place | Account | Setup |
|---|---|---|---|
| [ ] | GitHub | yes | The repository itself. Set `"repo"` in `site.json`. |
| [ ] | IPFS node inside each push job | none | Nothing to do. Compares all files, then rebuilds the records from that copy alone. |
| [ ] | GitHub Pages: every deal and proof as readable text, and `all.txt` | the same | Settings, Pages, Source: GitHub Actions. Then the repository variable `PUBLISH_WEBSITE` = 1. Needs a public repository. |
| [ ] | IPFS, first host | free | Secrets `IPFS_RPC_URL` and `IPFS_RPC_TOKEN` from a host with a Kubo compatible address |
| [ ] | IPFS, second host or own node | free | The same names with `_2` at the end |
| [ ] | Internet Archive | free | Secrets `IA_KEY` and `IA_SECRET` from archive.org/account/s3.php, and `website` in `site.json` |
| [ ] | Software Heritage | none | `repo` in `site.json`. Needs a public repository. |
| [ ] | Second code site | free | Secret `SECOND_GIT_URL`. The push is never forced, so nobody can replace old history there. |
| [ ] | Zenodo | free | Turn the repository on in Zenodo; each release gets a permanent number |
| [ ] | `history.bundle` in every copy | none | `credible-deals restore-copy --from ADDRESS --out back` rebuilds everything from one copy |

Nothing public is sent before `"public": true` stands in `site.json`.

`credible-deals check-copy --site site --url ADDRESS` compares every file of a copy with yours.

## 5. Money and donations

| Done | Method | What it proves | Setup |
|---|---|---|---|
| [ ] | Donation deal in a smart contract | The money is locked before the model answers. It can only go to the announced places; if you stay silent, a charity gets it. | Skill [donation-contract](../.agents/skills/donation-contract/SKILL.md). Default network is Ethereum mainnet (chain 1), named first; Sepolia (11155111) for free tests. Other proven ways stay possible where clearly better (a charity that has only another proven address, or a card/bank donation with a receipt), with a one-line reason. Check: `credible-deals check-donation-deal` (defaults to Ethereum). Tested in forge tests and on a local fork of Ethereum mainnet with real USDC. Real deals cost the donation plus gas measured 2026-12-29 on a local fork: deploy ~836,450 gas, lock ~192,162, pay ~100,271, refund/refuse ~81,264; at 0.0545 gwei and ETH $1,581.49 that is about $0.072 deploy + $0.025 per deal (per deal approve+lock+pay 347,991 gas ~$0.030; estimates, not a bill). Fees beside small amounts: at 1 gwei ~$0.55 per deal; at 10 gwei ~$5.50 per deal and ~$13.23 deploy - a 10-cent donation would pay 55x its amount, a $1 donation 5.5x. Cheaper ways that stay on Ethereum: one collected donation with a public list of the single amounts (one settlement tx); one timestamp for many records (free signed off-chain EAS attestation, or one anchor for a Merkle root); one shared deployment for many deals. The contract opens and settles each deal separately (approve + open + pay); do not promise one transaction per deal unless one collected transaction is implemented. |
| [ ] | List of charities with their addresses | The receiver is a known charity | Default list is EMPTY: on 2026-12-29 none of GiveWell, GiveDirectly, EFF or Against Malaria Foundation published an Ethereum address on its own official page (Endaoment lists only non-Ethereum L2 contracts). Use `credible-deals charities --check-onchain` (Ethereum mainnet chain 1) after adding an address verified at the charity's own official page with URL, date and EIP-55 checksum; never guess. |

Real money: ask the owner before each deployment and each deposit. Never put a wallet key in a file of the repo,
in a command line, or in a chat.

## 6. People and accounts that confirm you

| Done | Method | What it proves | Setup |
|---|---|---|---|
| [ ] | Same key on GitHub, website, email and a public post of the policy | Several accounts would have to be taken over at once | Owner puts the line from `identity-statement` there |
| [ ] | PGP or attestations by known people | People who know you confirm the key | Each person signs your key line and publishes it |
| [ ] | Person on video or in a live call | A known person confirms the key and the offer | Record it, put its SHA-256 into a record, and timestamp it |
| [ ] | Promises and predictions before a run | You did not change the rules afterwards | Put the file in `docs/prereg/` (create it for your own plans), then `credible-deals anchor`. |

## 7. For models

| Done | Method | Use | Setup |
|---|---|---|---|
| [ ] | 22 tools | Read the policy, history and proofs, check a promise or an offer, record your own steps, add proofs later. Read-only without a key; agent mode with a key (default, no `commit_deal`); owner mode with `--owner` (also `commit_deal`) | `credible-deals mcp-config` prints the settings (`--owner` for the owner server) |
| [ ] | Inspect AI adapter | The same tools inside an experiment | `pip install inspect_ai` |
| [ ] | `llms.txt` and `all.txt` | Plain text that a model can read now or learn from later | `credible-deals build-website --repo . --out site` |
| [ ] | Skills for agents | An agent picks the proofs that fit the deal and sets them up | `AGENTS.md`, `.agents/skills`, the same in `.claude/skills` |
| [ ] | Private deals | Only the hash is public | `--visibility private` |

## What is honest to say today (for this template)

This template has **zero deals** and **zero proofs**. No real deal has been paid yet. A place counts as a copy
only after `check-copy` has read it.
