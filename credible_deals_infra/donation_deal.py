"""Read a donation deal from its smart contract and compare it with the signed offer. Reads only; it never sends money."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from .eth_anchor import eth_rpc_call, keccak256

ARTIFACT = Path(__file__).with_name("donation_deals_contract.json")
STATES = ("none", "money is locked", "paid to the chosen charity", "refused, reason is public", "paid to the default charity after the deadline")


def _code_is_ours(code: str, token: str, token_decimals: int | None = None, chain_id: int | None = None) -> bool:
    """The deployed program must be exactly ours; only the immutable values are filled in when it is deployed.

    The immutables are the token address, the token's decimals and the chain id at deployment. The pin
    stores their zero placeholders, and each is patched here before comparing. The trailing 53-byte
    Solidity CBOR metadata (IPFS hash) differs between otherwise identical compilations, so compare the
    executable code before the metadata.
    """
    a = json.loads(ARTIFACT.read_text())
    want = bytearray(bytes.fromhex(a["runtime"]))
    for start in a["token_positions"]:
        want[start:start + 32] = bytes.fromhex(token[2:].rjust(64, "0"))
    decimals_positions = a.get("token_decimals_positions", [])
    if decimals_positions:
        if token_decimals is None or not 0 <= token_decimals <= 255:
            return False
        for start in decimals_positions:
            want[start:start + 32] = token_decimals.to_bytes(32, "big")
    chain_id_positions = a.get("chain_id_positions", [])
    if chain_id_positions:
        if chain_id is None:
            return False
        for start in chain_id_positions:
            want[start:start + 32] = chain_id.to_bytes(32, "big")
    got = bytearray(bytes.fromhex(code[2:]))
    if len(got) != len(want):
        return False
    # Solidity appends CBOR metadata starting with a2 64 'ipfs' 58 22 12 20 + 32-byte IPFS hash
    # + 64 'solc' ... 0033. The IPFS hash differs between otherwise identical compilations.
    marker = bytes.fromhex("a264697066735822")
    gi, wi = bytes(got).rfind(marker), bytes(want).rfind(marker)
    if gi > 0 and wi > 0:
        return bytes(got[:gi]) == bytes(want[:wi])
    return bytes(got) == bytes(want)


def _optional_call(chain: str, contract: str, sig: str, rpc_url: str | None) -> bytes | None:
    """A view call that an older deployment may not have: None when it reverts, never an error."""
    data = "0x" + keccak256(sig.encode())[:4].hex()
    try:
        out = eth_rpc_call(chain, "eth_call", [{"to": contract, "data": data}, "latest"], rpc_url)
    except Exception:
        return None
    return bytes.fromhex(out[2:]) if out and out != "0x" else None


def read(chain: str, contract: str, deal_id: int, rpc_url: str | None = None, offer_sha256: str = "") -> dict[str, Any]:
    def call(sig: str, *args: int) -> bytes:
        data = "0x" + keccak256(sig.encode())[:4].hex() + "".join(f"{a:064x}" for a in args)
        return bytes.fromhex(eth_rpc_call(chain, "eth_call", [{"to": contract, "data": data}, "latest"], rpc_url)[2:])
    addr = lambda b: "0x" + b[-20:].hex()
    token = addr(call("token()"))
    chain_id = int(eth_rpc_call(chain, "eth_chainId", [], rpc_url), 16)
    contract_chain_id = (lambda b: int.from_bytes(b, "big") if b else None)(_optional_call(chain, contract, "chainId()", rpc_url))
    # The token's decimals: 1 unit of USDC is 0.000001 USDC (6 decimals). Amounts are kept in smallest units above.
    decimals = _optional_call(chain, contract, "tokenDecimals()", rpc_url)
    token_decimals = int.from_bytes(decimals, "big") if decimals else None
    w = [x for x in (lambda d: [d[i:i + 32] for i in range(0, len(d), 32)])(call("deals(uint256)", deal_id))]
    state, default = int.from_bytes(w[2], "big"), int.from_bytes(w[3], "big")
    out = {"program_is_ours": _code_is_ours(eth_rpc_call(chain, "eth_getCode", [contract, "latest"], rpc_url), token, token_decimals, contract_chain_id), "state": STATES[state], "token": token,
           "amount_smallest_units": int.from_bytes(w[4], "big"), "judge": addr(w[0]), "deadline_unix": int.from_bytes(w[1], "big"), "default_charity": addr(call("charities(uint256)", default)),
           "if_refused_goes_to": addr(w[5]), "offer_sha256": w[6].hex(), "evidence_sha256": w[7].hex()}
    # Which chain is this? A charity address means a different owner on another chain, so the record says the chain id.
    out["chain_id"] = chain_id
    out["contract_chain_id"] = contract_chain_id
    out["token_decimals"] = token_decimals
    out["amount_whole_units"] = (out["amount_smallest_units"] / (10 ** out["token_decimals"])) if out["token_decimals"] is not None else None
    out["money_locked_now"] = state == 1 and out["deadline_unix"] > time.time()
    out["about_this_offer"] = out["offer_sha256"] == offer_sha256 if offer_sha256 else None
    out["ok"] = bool(out["program_is_ours"] and state and out["about_this_offer"] is not False)
    out["not_proven"] = "The judge decides whether the deal was kept. The contract makes the decision public and limits where the money can go."
    return out


def add_commands(sub: Any) -> None:
    def run(ns: Any) -> int:
        r = read(ns.chain, ns.contract, ns.id, ns.rpc_url, ns.offer_sha256)
        print(json.dumps(r, indent=1))
        return 0 if r["ok"] else 1
    p = sub.add_parser("check-donation-deal", help="Read a donation deal from its smart contract and compare it with the offer")
    p.add_argument("--chain", default="ethereum"); p.add_argument("--rpc-url"); p.add_argument("--contract", required=True); p.add_argument("--id", type=int, required=True); p.add_argument("--offer-sha256", default=""); p.set_defaults(func=run)
