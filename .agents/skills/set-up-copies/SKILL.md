---
name: set-up-copies
description: Set up GitHub Pages, IPFS, the Internet Archive, Software Heritage and a second code site, so each push updates every copy by itself. Use for setup, or when a copy is missing or differs.
---

# Set up the copies

Each push checks all records, builds the website with every deal and its proof, and sends it out (`.github/workflows/copies.yml`). A place that is not set up is skipped.

1. Try everything at home first, nothing leaves the computer:
   `credible-deals build-website --repo . --out site`, start `ipfs daemon --offline`, then
   `IPFS_RPC_URL=http://127.0.0.1:5001 IPFS_GATEWAY=http://127.0.0.1:8080 credible-deals send-copies --site site`
   and `credible-deals restore-copy --from URL_FROM_THE_RESULT --out back`.
2. Ask the owner to open the free accounts and to save the keys as repository secrets (Settings, Secrets and variables, Actions). The setup page `docs/METHODS.md` has one line for each place. Do not ask for the keys in a chat.
3. When the owner has made the repository public: set `"public": true`, `"repo"` and `"website"` in `site.json`, choose GitHub Actions under Settings, Pages, and add the repository variable `PUBLISH_WEBSITE` with the value 1.
4. Push. Read the result in `copies/log.jsonl`. Put an address into `places` in `site.json` only when its state is "same as ours".

Public copies can't be taken back. Before step 3, run the secret scan and look through the website once.
