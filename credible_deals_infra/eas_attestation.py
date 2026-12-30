"""Ethereum Attestation Service (EAS) defaults for deal attestations.

Standard: Ethereum Attestation Service (EAS), an Ethereum attestation standard.
Official contract addresses read 2026-12-29 from the project's own deployment files:
https://github.com/ethereum-attestation-service/eas-contracts/tree/master/deployments
  mainnet/EAS.json, mainnet/SchemaRegistry.json, sepolia/EAS.json, sepolia/SchemaRegistry.json

Default mode is a FREE signed off-chain attestation: the attester signs an EIP-712
typed-data digest locally (no transaction, no gas, no account). Writing the attestation
on-chain through the EAS contract is OPTIONAL and costs gas; it needs a funded wallet
and Ram's approval.

Chain defaults: Ethereum mainnet (chain 1), named first; Sepolia (11155111) for tests.
Other proven ways stay possible where clearly better (e.g. a charity with only another proven address, or a card/bank donation with a receipt), with a one-line reason.
"""

from __future__ import annotations

from typing import Any

from credible_deals_infra.eth_anchor import resolve_chain, keccak256, to_checksum_address

OFFICIAL_DEPLOYMENTS_URL = "https://github.com/ethereum-attestation-service/eas-contracts/tree/master/deployments"
CHECKED_DATE = "2026-12-29"

MAINNET = {
    "chain": "ethereum",
    "chain_id": 1,
    "eas": to_checksum_address("0xA1207F3BBa224E2c9c3c6D5aF63D0eb1582Ce587"),
    "schema_registry": to_checksum_address("0xA7b39296258348C78294F95B872b282326A97BDF"),
    "source": OFFICIAL_DEPLOYMENTS_URL + "/mainnet",
}
SEPOLIA = {
    "chain": "sepolia",
    "chain_id": 11155111,
    "eas": to_checksum_address("0xC2679fBD37d54388Ce493F1DB75320D236e1815e"),
    "schema_registry": to_checksum_address("0x0a7E2Ff54e76B8E6659aedc9103FB21c038050D0"),
    "source": OFFICIAL_DEPLOYMENTS_URL + "/sepolia",
}
SCHEMA = "bytes32 digest,string kind,string ref"
DOMAIN_TYPE = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
ATTESTATION_TYPE = "Attestation(bytes32 digest,string kind,string ref)"


def contracts(chain: str = "ethereum") -> dict[str, Any]:
    c = resolve_chain(chain)
    if c == "ethereum":
        return dict(MAINNET)
    if c == "sepolia":
        return dict(SEPOLIA)
    raise ValueError(f"No EAS defaults for chain {chain!r}; use ethereum (1) or sepolia (11155111)")


def _abi_word(value: bytes) -> bytes:
    assert len(value) == 32
    return value


def _addr_word(addr: str) -> bytes:
    return bytes.fromhex(addr[2:].rjust(64, "0"))


def schema_uid(schema: str = SCHEMA, resolver: str | None = None, revocable: bool = True) -> str:
    """EAS schema UID = keccak256(abi.encodePacked(schema, resolver, revocable))."""
    resolver_word = bytes(20) if not resolver else bytes.fromhex(resolver[2:])
    packed = schema.encode("utf-8") + resolver_word + (b"\x01" if revocable else b"\x00")
    return "0x" + keccak256(packed).hex()


def build_offchain_attestation(digest_sha256: str, kind: str, ref: str = "", chain: str = "ethereum") -> dict[str, Any]:
    """Build the FREE default: an EIP-712 typed-data digest to sign off-chain (no gas, no tx)."""
    cfg = contracts(chain)
    d = digest_sha256.lower().removeprefix("0x")
    if len(d) != 64:
        raise ValueError("digest_sha256 must be 32-byte hex")
    domain_sep = keccak256(
        _abi_word(keccak256(DOMAIN_TYPE.encode()))
        + _abi_word(keccak256(b"EAS"))
        + _abi_word(keccak256(b"1.0.0"))
        + cfg["chain_id"].to_bytes(32, "big")
        + _addr_word(cfg["eas"])
    )
    struct_hash = keccak256(
        _abi_word(keccak256(ATTESTATION_TYPE.encode()))
        + bytes.fromhex(d)
        + _abi_word(keccak256(kind.encode()))
        + _abi_word(keccak256(ref.encode()))
    )
    full = keccak256(b"\x19\x01" + domain_sep + struct_hash)
    return {
        "mode": "signed_offchain",
        "cost": "free (no transaction, no gas)",
        "standard": "Ethereum Attestation Service (EAS) EIP-712 typed data",
        "chain": cfg["chain"],
        "chain_id": cfg["chain_id"],
        "verifying_contract": cfg["eas"],
        "schema": SCHEMA,
        "schema_uid": schema_uid(),
        "digest": "0x" + full.hex(),
        "digest_sha256": d,
        "kind": kind,
        "ref": ref,
        "typed_data": {
            "primaryType": "Attestation",
            "domain": {"name": "EAS", "version": "1.0.0", "chainId": cfg["chain_id"], "verifyingContract": cfg["eas"]},
            "types": {"Attestation": [
                {"name": "digest", "type": "bytes32"},
                {"name": "kind", "type": "string"},
                {"name": "ref", "type": "string"},
            ]},
            "message": {"digest": "0x" + d, "kind": kind, "ref": ref},
        },
        "source": cfg["source"],
        "checked_date": CHECKED_DATE,
    }


def onchain_option(chain: str = "ethereum") -> dict[str, Any]:
    """On-chain attestation is OPTIONAL and costs gas; submit through the EAS contract."""
    cfg = contracts(chain)
    return {
        "mode": "onchain_optional",
        "cost": "gas only (estimate before sending)",
        "chain": cfg["chain"],
        "chain_id": cfg["chain_id"],
        "eas": cfg["eas"],
        "schema_registry": cfg["schema_registry"],
        "source": cfg["source"],
    }
