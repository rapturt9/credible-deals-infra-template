# keys/

This empty template does not ship a signing key.

Run `scripts/setup_template.sh` (or `credible-deals init . --priv-key PATH`) to generate your own Ed25519 keypair.
The public key is written to `keys/deals_ed25519.pub`; the private key stays outside the repository
(mode 0600, default `~/.config/credible-deals/deals_ed25519.pem`). Never commit a private key.
