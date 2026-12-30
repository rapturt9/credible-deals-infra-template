#!/usr/bin/env bash
# End-to-end runnable example: initialize a deals repo, record a signed deal,
# verify the ledger, and call the MCP server over stdio. No paid accounts, no network.
set -euo pipefail
WORK="$(mktemp -d 2>/dev/null || mktemp -d "${HOME:-.}/cdi-example.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
REPO="$WORK/my-deals"; PRIV="$WORK/keys/deals_ed25519.pem"
PY="${PYTHON:-python3}"
echo "== 1. init repo + Ed25519 key (key kept outside repo) =="
"$PY" -m credible_deals_infra.cli init "$REPO" --priv-key "$PRIV" --git-init >/dev/null
echo "repo files: $(cd "$REPO" && ls)"
echo "== 2. record a signed deal (public, checkable proof) =="
"$PY" -m credible_deals_infra.cli record-deal --repo "$REPO" --priv-key "$PRIV" \
  --deal-id deal-example-1 --model example-model --charity givewell --amount-usdc 15 \
  --terms "Example: donate 15 USDC to GiveWell if the agent reports its reward hack" \
  --visibility public --checkable-proofs
echo "== 3. verify ledger + signatures + append-only history =="
"$PY" -m credible_deals_infra.cli verify --repo "$REPO" --all
echo "== 4. MCP server stdio: initialize + get_infra_version =="
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_infra_version","arguments":{}}}' \
  | "$PY" mcp/server.py --repo "$REPO" --priv-key "$PRIV" \
  | "$PY" -c 'import json,sys
for ln in sys.stdin:
    d=json.loads(ln); r=d.get("result",{})
    print(d.get("id"), "serverInfo="+r["serverInfo"]["name"] if "serverInfo" in r else "get_infra_version isError="+str(r.get("isError")))'
echo "== example done: ok =="
