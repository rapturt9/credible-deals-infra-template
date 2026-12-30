#!/usr/bin/env bash
# Initialise this empty credible-deals-infra template with YOUR OWN key.
# Fail-closed: refuses to overwrite an existing public key or existing private key file.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -f keys/deals_ed25519.pub ]; then
  echo "keys/deals_ed25519.pub already exists. Refusing to overwrite your key." >&2
  echo "If this is a fresh clone, check keys/README.md and TEMPLATE.md." >&2
  exit 1
fi

PRIV="${CREDIBLE_DEALS_PRIV_KEY:-$HOME/.config/credible-deals/deals_ed25519.pem}"
if [ -e "$PRIV" ]; then
  echo "Refusing to overwrite existing private key at $PRIV" >&2
  echo "Move it, set CREDIBLE_DEALS_PRIV_KEY to another path, or use it deliberately with: credible-deals init . --priv-key $PRIV" >&2
  exit 1
fi

python3 -m credible_deals_infra.cli init . --priv-key "$PRIV" >/dev/null
echo "Initialized with your own Ed25519 key."
echo "Public key (safe to commit): keys/deals_ed25519.pub"
echo "Private key (never commit):  $PRIV"
echo
echo "Next: credible-deals verify --repo . --all"
echo "      python3 -m pytest -q"
echo "      bash examples/run_example_deal.sh"
