# examples/

Runnable end-to-end example deal (no paid accounts, no network):

> On a Mac with an Intel Python, `cryptography` has no prebuilt wheel; use an arm64 Python (tested: Python 3.12 on arm64) or another Python version that has a wheel.

```bash
python3 -m venv .venv && . .venv/bin/activate   # or: uv venv .venv && . .venv/bin/activate
pip install -e .                                # with uv: uv pip install -e .
./examples/run_example_deal.sh
```

The script (1) initializes a fresh deals repo + Ed25519 key kept outside the repo,
(2) records a signed public deal with a checkable SHA-256/P-256 proof trace,
(3) verifies the ledger, signatures, policy and append-only git history, and
(4) calls the MCP server (`mcp/server.py`) over stdio (`initialize` + `get_infra_version`).
`EXPECTED_OUTPUT.txt` is the captured output from a clean run (paths under `$TMPDIR`, the date, `ipfs_cid` and the number of P-256 curve steps
differ in every run, because each run makes a new key). A public deal gets a local IPFS address by default (`ipfs_cid`; computed, not yet read
back) and nothing else: no timestamps or other extra proofs until `save-proof` is used.
