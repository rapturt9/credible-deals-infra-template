# proofs/

Extra proofs are by choice: recording a deal writes the signed record and its readable page, plus a local IPFS
copy for a public deal (computed, not yet read back; off for private deals and with `ipfs=false`/`--no-ipfs`).
`credible-deals verify --repo . --all` never complains about a deal without timestamps or other extra proofs —
it says "no outside timestamp". Add proofs (also to an older deal) with the tool `save_proof(deal_id, kinds)` or
`credible-deals save-proof --deal-id ID --kinds timestamps,ipfs,...`. A proof added later says so:
every entry in `proofs/deals/<deal_id>.json` carries `added_utc` and `added_later`, and the true time of a
timestamp is the moment the outside service wrote the hash down (never earlier than `added_utc`).

Files are named by deal id so a folder can be read in a minute:

| Path | What it is |
|---|---|
| `proofs/deals/<deal_id>.json` | manifest for one deal: the record it proves (`record_sha256`), each proof kind, `added_utc`, files, errors; old entries are kept |
| `proofs/anchors/<deal_id>.ots`, `.tsr`, `.anchor.json` | OpenTimestamps (Bitcoin), FreeTSA, and the receipts bundle for that deal (Sigstore Rekor included) |
| `proofs/ipfs/<cid>.json` | local IPFS CIDv1 copy of the record; the manifest says which deal it belongs to (keeping the file does not promise an IPFS node hosts it) |
| `proofs/checkable/<record_id>.md` | optional step-by-step SHA-256 and P-256 trace (`--checkable-proofs`) |
| `proofs/tee/<deal_id>__<sha256[:12]>.json` | TEE attestation (honest software fallback when no hardware TEE is present) |
| `proofs/evidence/<deal_id>/<sha256>.<ext>` | an evidence file or text kept under its SHA-256 |

Kinds: `timestamps` (OpenTimestamps/Rekor/FreeTSA), `ipfs`, `ethereum` (needs our anchor wallet; costs money),
`tee`, `live_answer` (needs the caller's own fresh text), `evidence_file` (text or a file inside the repo).
This folder is empty until a proof is written.
