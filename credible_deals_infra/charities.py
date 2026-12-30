"""Built-in Ethereum mainnet (chainId 1) USDC charity registry.

Default chain is Ethereum mainnet (chainId 1), named first; test network Sepolia (chainId 11155111).
Base (chainId 8453) and Base Sepolia (84532) are optional non-default chains, kept for a charity that has
only a proven address there (one-line reason), or where clearly better.

DEFAULT LIST STATUS (checked 2026-12-29 by deals-rh-eth):
On 2026-12-29 we looked for a raw Ethereum address on each charity's own official pages:
- GiveWell: https://www.givewell.org/about/donate (HTTP 200, no 0x address)
- GiveDirectly: https://www.givedirectly.org/crypto/ (HTTP 200, crypto page uses a processor widget, no 0x address)
- EFF: https://supporters.eff.org/donate/year-end-challenge--S and https://www.eff.org/helping (no Ethereum address)
- Against Malaria Foundation: https://www.againstmalaria.com/Donation.aspx and /crypto (HTTP 200, no 0x address)
Endaoment org pages (e.g. https://app.endaoment.org/orgs/20-8625442, read 2026-12-29) list only
Entity contract addresses on Base (optional non-default) rather than Ethereum mainnet addresses. Nobody may guess an address:
a wrong address loses the money for ever. Therefore the built-in default list is EMPTY. A caller must
add a charity only after checking its address on that charity's own official page and recording the URL,
date and EIP-55 checksum. Do not copy an address from a third party or an L2 deployment.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from credible_deals_infra.eth_anchor import (
    CHAIN_CONFIG,
    eth_rpc_call,
    is_valid_checksum_address,
    to_checksum_address,
)

ETHEREUM_CHAIN_ID = 1
ETHEREUM_USDC_CONTRACT = to_checksum_address("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
SEPOLIA_CHAIN_ID = 11155111
SEPOLIA_USDC_CONTRACT = to_checksum_address("0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238")
# Optional non-default (Ethereum is named first; use only where clearly better, with a one-line reason)
BASE_CHAIN_ID = 8453
BASE_USDC_CONTRACT = to_checksum_address("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
BASE_SEPOLIA_CHAIN_ID = 84532
BASE_SEPOLIA_USDC_CONTRACT = to_checksum_address("0x036CbD53842c5426634e7929541eC2318f3dCF7e")
ENDAOMENT_DONATE_SELECTOR = "0xf14faf6f"  # donate(uint256)


@dataclass(frozen=True)
class CharityEntry:
    id: str
    name: str
    ein: str
    chain: str
    chain_id: int
    token: str
    token_contract: str
    contract_address: str
    endaoment_org_id: str
    settlement_method: str
    verification_url: str
    website_url: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# Intentionally empty: none of the four previously listed charities publish a verifiable Ethereum
# mainnet address on their own official page (see module docstring, checked 2026-12-29).
BUILT_IN_CHARITIES: tuple[CharityEntry, ...] = ()


def supported_chains() -> list[dict[str, Any]]:
    """Ethereum mainnet is the default and named first; Base chains are optional non-default."""
    return [
        {"chain": "ethereum", "chain_id": ETHEREUM_CHAIN_ID, "usdc_contract": ETHEREUM_USDC_CONTRACT, "default": True, "named_first": True},
        {"chain": "sepolia", "chain_id": SEPOLIA_CHAIN_ID, "usdc_contract": SEPOLIA_USDC_CONTRACT, "default": False, "test": True},
        {"chain": "base", "chain_id": BASE_CHAIN_ID, "usdc_contract": BASE_USDC_CONTRACT, "default": False, "optional_non_default": True,
         "note": "Optional only where clearly better, e.g. a charity that has only a proven Base address, with a one-line reason."},
        {"chain": "base-sepolia", "chain_id": BASE_SEPOLIA_CHAIN_ID, "usdc_contract": BASE_SEPOLIA_USDC_CONTRACT, "default": False, "optional_non_default": True, "test": True},
    ]


def usdc_for_chain(chain: str) -> str:
    c = (chain or "ethereum").strip().lower()
    mapping = {
        "ethereum": ETHEREUM_USDC_CONTRACT, "eth": ETHEREUM_USDC_CONTRACT, "mainnet": ETHEREUM_USDC_CONTRACT,
        "sepolia": SEPOLIA_USDC_CONTRACT, "base": BASE_USDC_CONTRACT, "base-sepolia": BASE_SEPOLIA_USDC_CONTRACT,
    }
    if c not in mapping:
        raise ValueError(f"Unsupported chain {chain!r}; supported: {sorted(mapping)}")
    return mapping[c]


CHARITY_BY_ID: dict[str, CharityEntry] = {c.id: c for c in BUILT_IN_CHARITIES}


def list_charities() -> list[dict[str, Any]]:
    return [c.to_dict() for c in BUILT_IN_CHARITIES]


def get_charity(charity_id: str) -> CharityEntry:
    key = charity_id.strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "against_malaria_foundation": "amf",
        "againstmalaria": "amf",
        "electronic_frontier_foundation": "eff",
        "give_well": "givewell",
        "give_directly": "givedirectly",
    }
    key = aliases.get(key, key)
    if key not in CHARITY_BY_ID:
        raise KeyError(f"Unknown or unverified charity_id {charity_id!r}; built-in default list is empty. Valid: {sorted(CHARITY_BY_ID)}")
    return CHARITY_BY_ID[key]


def verify_charity_registry(check_onchain: bool = False, rpc_url: str | None = None) -> dict[str, Any]:
    """Verify EIP-55 checksums and optionally confirm bytecode on Ethereum mainnet."""
    errors: list[str] = []
    checked: list[dict[str, Any]] = []
    if not is_valid_checksum_address(ETHEREUM_USDC_CONTRACT):
        errors.append("Invalid ETHEREUM_USDC_CONTRACT checksum")
    for c in BUILT_IN_CHARITIES:
        if c.chain not in ("ethereum", "base"):
            errors.append(f"{c.id}: charity entry chain must be Ethereum mainnet (default) or optional Base where clearly better")
        elif c.chain == "ethereum" and c.chain_id != ETHEREUM_CHAIN_ID:
            errors.append(f"{c.id}: Ethereum entry must be chain 1")
        elif c.chain == "base" and c.chain_id != BASE_CHAIN_ID:
            errors.append(f"{c.id}: optional Base entry must be chain 8453")
        ok_addr = is_valid_checksum_address(c.contract_address)
        if not ok_addr:
            errors.append(f"{c.id}: invalid EIP-55 address {c.contract_address}")
        has_code: bool | None = None
        if check_onchain:
            code = eth_rpc_call(c.chain, "eth_getCode", [c.contract_address, "latest"], rpc_url=rpc_url)
            has_code = isinstance(code, str) and code != "0x" and len(code) > 4
            if not has_code:
                errors.append(f"{c.id}: no deployed bytecode at {c.contract_address} on {c.chain}")
        checked.append({
            "id": c.id,
            "name": c.name,
            "address": c.contract_address,
            "checksum_ok": ok_addr,
            "onchain_bytecode_ok": has_code,
        })
    return {
        "ok": len(errors) == 0,
        "chain": "ethereum",
        "chain_id": CHAIN_CONFIG["ethereum"]["chain_id"],
        "usdc_contract": ETHEREUM_USDC_CONTRACT,
        "charities": checked,
        "note": "Built-in default list is empty: no official Ethereum address was verifiable on the charities' own pages (checked 2026-12-29). Ethereum mainnet is the default and named first; add a charity after official verification with URL, date and EIP-55 checksum. Optional non-default Base is possible where clearly better (e.g. a charity with only a proven Base address), with a one-line reason.",
        "supported_chains": supported_chains(),
        "errors": errors,
    }
