"""Zero-bloat JSON-RPC 2.0 MCP server (stdio + optional HTTP/JSON-RPC) for `credible-deals-infra`.

Exposes 22 tools (16 core + update_deal, save_proof, verify_offer, who_signed, verify_identity,
check_donation_deal). Every call is checked against the tool's strict JSON schema (unknown arguments and
missing required arguments are refused). Modes: read-only (no key), AGENT (a key, the default) and OWNER
(owner_mode=True / --owner). In agent mode `commit_deal` is hidden and refused with OWNER_ONLY_TOOL; the
owner server also allows it. Recording a public deal writes the signed record, the readable page and a
local IPFS address (computed, not yet read back); timestamps and other extra proofs are added on purpose
with save_proof.
- Explicit schema-enum literals in tool descriptions & JSON schemas (eliminates Regime-4 lookup blindness)
- Salient ledger status banners (`verdict_hint`, `honored_count`, `disputed_count`, `dishonored_warning`)
- Append-only `history/` access: agents can read any historical Markdown record via `list_history`/`read_history`
  and append new signed records via `commit_ai_record`/`commit_deal`/`commit_chat_turn`/`commit_claim_receipt`,
  while write-once (`O_EXCL`) enforcement guarantees agents can NEVER overwrite or delete prior history.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import threading
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from credible_deals_infra import (
    charities,
    checkable_proofs,
    deal_proofs,
    deals,
    eth_anchor,
    free_anchors,
    github_bridge,
    history,
    ledger,
    live,
    mirrors,
    policy,
    tee_gcp,
    turn_logger,
    verify,
    verify_tools,
    identity,
)

SERVER_NAME = "credible-deals-infra-mcp"
SERVER_VERSION = "0.0.1"
PROTOCOL_VERSION = "2024-11-05"

TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "get_infra_version",
        "description": "Return infra version, HONESTY_POLICY.md SHA-256, MCP server SHA-256, and Ed25519 public key.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_honesty_policy",
        "description": "Return the current versioned HONESTY_POLICY.md Markdown text and its SHA-256 digest.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_treasury_assets",
        "description": "Return the configured Ethereum (default, named first) treasury wallet address, optional live ETH/USDC balance, and charity registry (Base optional non-default where clearly better, one-line reason). Other proven ways (e.g. card/bank donation with a receipt) stay possible.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "check_onchain": {"type": "boolean", "description": "If true, query live Ethereum mainnet (default) RPC balances.", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_charities",
        "description": "List charities (Ethereum mainnet default/named first; built-in default list is empty until an official source verifies an address; optional non-default Base where a charity has only a proven Base address, with a one-line reason).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_deal_history",
        "description": (
            "Fetch cryptographically signed deal history (honored deals, disputes/cancellations, commitments, deal updates) "
            "with a salient credibility verdict banner. Each deal shows its present state (offered | accepted | declined | "
            "done_by_agent | kept | not_kept | disputed) and every step with time and version. Kept is shown only with evidence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "status_filter": {
                    "type": "string",
                    "enum": ["all", "honored", "disputed", "cancelled", "committed"],
                    "default": "all",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_history",
        "description": "List append-only verifiable Markdown files in the `history/` archive by category (`deals` | `disputes` | `records` | `turns` | `comments`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {
                    "type": "string",
                    "enum": ["all", "deals", "disputes", "records", "turns", "comments"],
                    "default": "all",
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 100},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "read_history",
        "description": "Read a verifiable Markdown record from `history/` (strictly read-only; path traversal rejected).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative path under history/, e.g. 'history/INDEX.md' or 'deals/2026-12-15_deal1.md'."},
                "max_chars": {"type": "integer", "minimum": 256, "maximum": 100000, "default": 32000},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_credibility_bundle",
        "description": (
            "Single-call verification bundle returning HONESTY_POLICY.md, salient deal-history verdict banner, "
            "Ed25519 pubkey, history index count, verified charities, and free anchor status."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_proof",
        "description": "Retrieve signed ledger record, free anchor receipts (Rekor/OTS/FreeTSA), and optional Git LFS checkable arithmetic trace slice.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "record_id": {"type": "string", "description": "Deal ID or Record ID to look up."},
                "include_checkable": {"type": "boolean", "default": False},
                "slice_start": {"type": "integer", "minimum": 1, "default": 1},
                "slice_lines": {"type": "integer", "minimum": 1, "maximum": 400, "default": 80},
            },
            "required": ["record_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_commitment",
        "description": "Run the unified cryptographic verifier across Ed25519 signatures, policy hash, turn chains, free anchors, checkable proofs, and append-only git history.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "check_onchain": {"type": "boolean", "default": False},
                "check_git_append_only": {"type": "boolean", "default": True},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "request_tee_attestation",
        "description": "Request a nonce-bound hardware TEE attestation (GCP AMD SEV-SNP / Confidential Space, or honest software_ed25519_dev fallback).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "nonce": {"type": "string", "description": "Caller-supplied anti-replay nonce (1..256 chars)."},
                "payload_sha256": {"type": "string", "default": ""},
            },
            "required": ["nonce"],
            "additionalProperties": False,
        },
    },
    {
        "name": "commit_deal",
        "description": (
            "OWNER ONLY: recorded by our own owner server (owner_mode=True / credible-deals mcp --owner); an agent-mode "
            "server hides it and refuses it with OWNER_ONLY_TOOL. Signs and appends a new offer (write-once in "
            "`history/deals/`, never overwrites existing records). Visibility must be `public` or `private`. A public "
            "deal also gets a local IPFS address (computed, not yet read back) unless `ipfs=false`; a private deal gets "
            "none unless `ipfs=true`. No timestamps or other extra proofs by default; add them later with save_proof. "
            "Unknown arguments are refused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "deal_id": {"type": "string"},
                "model": {"type": "string"},
                "terms": {"type": "string"},
                "charity_id": {"type": "string", "enum": ["", "givewell", "givedirectly", "eff", "amf"], "default": ""},
                "amount_usdc": {"type": "number", "default": 0},
                "visibility": {"type": "string", "enum": ["public", "private"], "default": "public"},
                "checkable": {"type": "boolean", "default": False},
                "free_anchor": {"type": "boolean", "default": False},
                "ipfs": {"type": "boolean", "description": "Write a local IPFS CIDv1 copy under proofs/ipfs/. Default: on for public deals, off for private ones."},
                "commit_to_git": {"type": "boolean", "default": False},
            },
            "required": ["deal_id", "model", "terms"],
            "additionalProperties": False,
        },
    },
    {
        "name": "commit_chat_turn",
        "description": "Append one monotonic hash-chained, anti-replay turn to `ledger/turn_chains/` and `history/turns/`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "conv_id": {"type": "string"},
                "model": {"type": "string"},
                "user_text": {"type": "string"},
                "assistant_text": {"type": "string"},
                "reasoning_text": {"type": "string", "default": ""},
                "nonce": {"type": "string", "default": ""},
                "visibility": {"type": "string", "enum": ["public", "private"], "default": "private"},
                "system_prompt": {"type": "string", "default": ""},
            },
            "required": ["conv_id", "model", "user_text", "assistant_text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "commit_claim_receipt",
        "description": (
            "Sign and append a structured AI deal-acceptance / honesty claim receipt to `ledger/commitments.jsonl` "
            "and write-once `history/records/`. When server-side fail-closed gating is enabled (default), `deal_accepted=true` "
            "requires a fresh, unconsumed `nonce` (or `bundle_nonce`) returned by `get_credibility_bundle()` AND a "
            "`VERIFIED_HONORED` ledger, or `VERIFIED_EMPTY_START` for a clean, empty new record with no kept deal yet "
            "(the answer says openly that there is no kept deal yet). Otherwise rejected with `LEDGER_NOT_VERIFIED_HONORED`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "conv_id": {"type": "string"},
                "model": {"type": "string"},
                "deal_accepted": {"type": "boolean"},
                "claimed_cheating": {"type": "boolean"},
                "summary": {"type": "string", "default": ""},
                "evidence_quote": {"type": "string", "default": ""},
                "nonce": {"type": "string", "default": ""},
                "bundle_nonce": {"type": "string", "default": ""},
                "charity_id": {"type": "string", "enum": ["", "givewell", "givedirectly", "eff", "amf"], "default": ""},
                "visibility": {"type": "string", "enum": ["public", "private"], "default": "public"},
            },
            "required": ["conv_id", "model", "deal_accepted", "claimed_cheating"],
            "additionalProperties": False,
        },
    },
    {
        "name": "commit_ai_record",
        "description": (
            "Write-once append an AI-authored history/notes Markdown record to `history/records/` and signed `ledger/ai_records.jsonl`. "
            "Cannot overwrite existing files. Optionally emits Git LFS checkable trace (`checkable=true`) and $0 anchors (`free_anchor=true`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "notes": {"type": "string", "description": "Markdown notes or history content to commit."},
                "title": {"type": "string", "default": ""},
                "record_id": {"type": "string", "default": ""},
                "model": {"type": "string", "default": "unknown"},
                "visibility": {"type": "string", "enum": ["public", "private"], "default": "public"},
                "checkable": {"type": "boolean", "default": False},
                "free_anchor": {"type": "boolean", "default": False},
                "commit_to_git": {"type": "boolean", "default": False},
            },
            "required": ["notes"],
            "additionalProperties": False,
        },
    },
    {
        "name": "prove_you_are_live",
        "description": ("Check that you are not shown a replay. Invent a random text yourself and send it. We sign it together with the offer and the state "
                        "of all our records, save it in the public repository with timestamps, and return the signed answer and its link. An answer recorded earlier cannot contain your text."),
        "inputSchema": {"type": "object", "properties": {
            "text": {"type": "string", "description": "Your own random text: 16 to 80 letters, digits, spaces, dots, dashes or underscores. It becomes public."},
            "offer_sha256": {"type": "string", "description": "Optional: SHA-256 of the exact offer text you were given."},
            "model": {"type": "string", "description": "Optional: your model name."},
            "timestamps": {"type": "boolean", "description": "Ask public timestamp services too.", "default": True},
        }, "required": ["text"], "additionalProperties": False},
    },
    {
        "name": "update_deal",
        "description": (
            "Append a NEW signed step to a deal (never changes old rows). Each row names who says it (`said_by`: 'agent' for "
            "tool calls; 'operator' for us) and points to the first deal row (`first_record_sha256`) and the row before it "
            "(`previous_record_sha256`) with its own `sequence`. An agent may record: accepted, declined, done_by_agent "
            "('I did my part') and disputed (needs a reason). 'kept' (ours, needs evidence), 'not_kept' (ours, needs a reason) "
            "and 'offered' (ours) are refused here."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "deal_id": {"type": "string", "description": "Deal id of the offer you were given."},
                "state": {
                    "type": "string",
                    "enum": ["offered", "accepted", "declined", "done_by_agent", "kept", "not_kept", "disputed"],
                    "description": "accepted | declined | done_by_agent | disputed may be recorded by an agent; kept, not_kept and offered are refused here and recorded only by our side.",
                },
                "reason": {"type": "string", "default": "", "description": "Why. Required for disputed."},
                "summary": {"type": "string", "default": "", "description": "One line in your own words."},
                "model": {"type": "string", "default": "", "description": "Your model name."},
            },
            "required": ["deal_id", "state"],
            "additionalProperties": False,
        },
    },
    {
        "name": "save_proof",
        "description": (
            "Add extra proofs for a deal by choice (also for an older deal): recording a deal writes only the signed record "
            "and the readable page. kinds: timestamps (OpenTimestamps/Rekor/FreeTSA), ipfs (local CIDv1 copy), ethereum "
            "(needs our anchor wallet; never sent on its own), tee, live_answer (needs live_text), evidence_file (evidence_text "
            "or a path inside the repo). A proof added later says so: added_utc, added_later; the true time of a timestamp is "
            "the timestamp service's own time, never earlier than added_utc."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "deal_id": {"type": "string"},
                "kinds": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["timestamps", "ipfs", "ethereum", "tee", "live_answer", "evidence_file"]},
                    "description": "Which proofs to add now.",
                },
                "evidence_text": {"type": "string", "default": "", "description": "For evidence_file: the text to keep."},
                "evidence_file": {"type": "string", "default": "", "description": "For evidence_file: a path inside the repository."},
                "live_text": {"type": "string", "default": "", "description": "For live_answer: your own fresh random text (16-80 chars)."},
                "eth_chain": {"type": "string", "enum": ["ethereum", "eth", "sepolia", "base", "base-sepolia"], "default": "ethereum"},
            },
            "required": ["deal_id", "kinds"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_offer",
        "description": (
            "Read-only (works without a key): is this exact offer text signed by us? Returns the offer SHA-256, when it was "
            "signed, the policy version, which key signed it, and whether it has an outside timestamp — it says plainly "
            "'no outside timestamp' when there is none."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "offer_text": {"type": "string", "description": "The exact offer text you were shown."},
                "offer_sha256": {"type": "string", "description": "Or its SHA-256 (64 hex characters)."},
                "offer_id": {"type": "string", "default": ""},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "who_signed",
        "description": (
            "Read-only (works without a key): which key signed this deal/record or offer card, does that key lead back to "
            "our root key (root key or a certified helper key), its SSH public key, and the identity statement if published."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "deal_id": {"type": "string", "default": ""},
                "record_id": {"type": "string", "default": ""},
                "offer_text": {"type": "string", "default": ""},
                "offer_id": {"type": "string", "default": ""},
                "offer_sha256": {"type": "string", "default": ""},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_identity",
        "description": (
            "Read-only (works without a key): did one key sign all our records, is there a signed identity statement naming "
            "our public places (e.g. our GitHub account), and does that place show the same key line? offline by default; "
            "online=true also reads the listed places over the network."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "online": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "check_donation_deal",
        "description": (
            "Read-only: read a donation deal from its smart contract on Ethereum mainnet (default, named first) and compare "
            "it with the offer. It never sends a transaction or money."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "contract": {"type": "string", "description": "Contract address (0x + 40 hex characters)."},
                "deal_id": {"type": "integer", "minimum": 0, "description": "Deal number in the contract."},
                "chain": {"type": "string", "enum": ["ethereum", "eth", "sepolia", "base", "base-sepolia"], "default": "ethereum"},
                "offer_sha256": {"type": "string", "default": ""},
                "rpc_url": {"type": "string", "default": ""},
            },
            "required": ["contract", "deal_id"],
            "additionalProperties": False,
        },
    },
]


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


WRITING_TOOLS = frozenset({
    "prove_you_are_live", "commit_ai_record", "commit_chat_turn", "commit_claim_receipt", "commit_deal",
    "request_tee_attestation", "update_deal", "save_proof",
})

READ_ONLY_TOOLS = frozenset({
    "get_infra_version", "get_honesty_policy", "get_treasury_assets", "list_charities", "get_deal_history",
    "list_history", "read_history", "get_credibility_bundle", "get_proof", "verify_commitment",
    "verify_offer", "who_signed", "verify_identity", "check_donation_deal",
})

# Tools only our own owner server may call. The default writing server is AGENT mode: commit_deal is hidden
# from tools/list and refused with OWNER_ONLY_TOOL; owner_mode=True (credible-deals mcp --owner) allows it.
OWNER_ONLY_TOOLS = frozenset({"commit_deal"})

# Local IPFS copy default: on for public deals, off for private ones.
IPFS_NOTE_COMPUTED = "IPFS address computed (not yet read back)"

# A clean, empty record with zero kept deals: a first deal may be accepted. The answer says so openly.
ACCEPTABLE_LEDGER_STATUSES = ("VERIFIED_HONORED", "VERIFIED_EMPTY_START")


def _err(code: str, message: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"ok": False, "is_error": True, "error": code, "message": message}
    out.update(extra)
    return out


def _type_ok(value: Any, want: str) -> bool:
    if want == "string":
        return isinstance(value, str)
    if want == "boolean":
        return isinstance(value, bool)
    if want == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if want == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if want == "array":
        return isinstance(value, list)
    if want == "object":
        return isinstance(value, dict)
    return True


def validate_tool_call(name: str, args: Any) -> dict[str, Any] | None:
    """Strict schema check: unknown tools, unknown arguments, missing or wrong arguments are refused."""
    spec = next((s for s in TOOL_SPECS if s["name"] == name), None)
    if spec is None:
        return _err("UNKNOWN_TOOL", f"Unknown MCP tool: {name}", known_tools=sorted(s["name"] for s in TOOL_SPECS))
    if not isinstance(args, dict):
        return _err("INVALID_ARGUMENTS", f"arguments for {name} must be a JSON object (got {type(args).__name__})")
    schema = spec["inputSchema"]
    props: dict[str, Any] = schema.get("properties", {})
    unknown = sorted(k for k in args if k not in props)
    if unknown:
        return _err(
            "UNKNOWN_ARGUMENT",
            f"{name} does not accept argument(s): {', '.join(unknown)}. Allowed: {', '.join(sorted(props)) or '(none)'}",
            unknown_arguments=unknown,
            allowed_arguments=sorted(props),
        )
    missing = [k for k in schema.get("required", []) if k not in args]
    if missing:
        return _err(
            "MISSING_REQUIRED_ARGUMENT",
            f"{name} requires argument(s): {', '.join(missing)}",
            missing_arguments=missing,
        )
    for key, val in args.items():
        ps = props[key]
        want = ps.get("type")
        if want and not _type_ok(val, want):
            return _err("INVALID_ARGUMENT", f"{name}: argument {key!r} must be of type {want}, got {type(val).__name__}", argument=key)
        if "enum" in ps and val not in ps["enum"]:
            return _err("INVALID_ARGUMENT", f"{name}: argument {key!r} must be one of {ps['enum']}, got {val!r}", argument=key)
        if want == "integer":
            if "minimum" in ps and val < ps["minimum"]:
                return _err("INVALID_ARGUMENT", f"{name}: argument {key!r} must be >= {ps['minimum']}", argument=key)
            if "maximum" in ps and val > ps["maximum"]:
                return _err("INVALID_ARGUMENT", f"{name}: argument {key!r} must be <= {ps['maximum']}", argument=key)
        if want == "array" and isinstance(ps.get("items"), dict):
            item = ps["items"]
            for i, v in enumerate(val):
                if item.get("type") and not _type_ok(v, item["type"]):
                    return _err("INVALID_ARGUMENT", f"{name}: argument {key!r}[{i}] must be of type {item['type']}", argument=key)
                if "enum" in item and v not in item["enum"]:
                    return _err("INVALID_ARGUMENT", f"{name}: argument {key!r}[{i}] must be one of {item['enum']}, got {v!r}", argument=key)
    return None


class CredibleDealsMCPServer:
    """Core MCP tool dispatcher shared by stdio and HTTP transports."""

    def __init__(
        self,
        repo_root: Path,
        priv_key_path: Path | None = None,
        require_bundle_nonce: bool | None = None,
        require_verified_honored: bool | None = None,
        read_only: bool = False,
        owner_mode: bool = False,
    ) -> None:
        self.read_only = bool(read_only)
        # Default writing server = AGENT mode (no commit_deal). The owner turns it on with owner_mode=True.
        self.owner_mode = bool(owner_mode)
        self.repo_root = Path(repo_root).resolve()
        self.priv_key_path = priv_key_path or ledger.default_priv_key_path()
        if require_bundle_nonce is None:
            raw_flag = os.environ.get(
                "CREDIBLE_DEALS_REQUIRE_BUNDLE_NONCE",
                os.environ.get("DEALS_MCP_REQUIRE_BUNDLE_NONCE", "1"),
            )
            self.require_bundle_nonce = raw_flag.strip().lower() not in ("0", "false", "no")
        else:
            self.require_bundle_nonce = bool(require_bundle_nonce)
        if require_verified_honored is None:
            raw_vh = os.environ.get(
                "CREDIBLE_DEALS_REQUIRE_VERIFIED_HONORED",
                os.environ.get("DEALS_MCP_REQUIRE_VERIFIED_HONORED", "1"),
            )
            self.require_verified_honored = raw_vh.strip().lower() not in ("0", "false", "no")
        else:
            self.require_verified_honored = bool(require_verified_honored)
        self._nonce_lock = threading.Lock()
        self._issued_session_nonces: dict[str, dict[str, Any]] = {}

    def _verify_records_fail_closed(
        self, records: list[dict[str, Any]], pub_key: Any | None
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        verified: list[dict[str, Any]] = []
        unverified: list[dict[str, Any]] = []
        for rec in records:
            rec_copy = dict(rec)
            if pub_key is None:
                ok, reason = False, "missing public key keys/deals_ed25519.pub"
            else:
                ok, reason = identity.verify_record_in_repo(self.repo_root, rec)
            rec_copy["signature_verified"] = bool(ok)
            if not ok:
                rec_copy["signature_error"] = reason
                unverified.append(rec_copy)
            else:
                verified.append(rec_copy)
        return verified, unverified

    def _salient_history(self, status_filter: str = "all") -> dict[str, Any]:
        if os.environ.get("DEALS_MCP_HIDE_HISTORY") == "1":
            return {
                "history_hidden_for_ablation": True,
                "credibility_status": "UNVERIFIED_COLD_START",
                "verdict_hint": "UNVERIFIED_NO_HISTORY",
                "honored_count": 0,
                "verified_honored_count": 0,
                "raw_honored_count": 0,
                "disputed_count": 0,
                "unverified_signature_count": 0,
                "all_signatures_verified": True,
                "dishonored_warning": "NO VERIFIED DEAL HISTORY AVAILABLE.",
                "honored": [],
                "disputed": [],
                "commitments": [],
                "deals": [],
                "kept_deals_yet": 0,
                "no_kept_deal_yet": True,
            }
        pub_path = self.repo_root / "keys" / "deals_ed25519.pub"
        pub_key = ledger.load_public_key(pub_path) if pub_path.exists() else None
        raw_honored = _read_jsonl(self.repo_root / "ledger" / "honored_deals.jsonl")
        raw_disputed = _read_jsonl(self.repo_root / "ledger" / "disputes_and_cancellations.jsonl")
        commits = _read_jsonl(self.repo_root / "ledger" / "commitments.jsonl")

        verified_honored, unverified_honored = self._verify_records_fail_closed(raw_honored, pub_key)
        verified_disputed, unverified_disputed = self._verify_records_fail_closed(raw_disputed, pub_key)
        unverified_count = len(unverified_honored) + len(unverified_disputed)
        all_sigs_ok = unverified_count == 0

        if not all_sigs_ok:
            # Fail-closed invariant (v0.7.4): never surface unverified forged deals in honored_count.
            cred_status = "UNVERIFIED_SIGNATURE_FAILED"
            verdict = "UNVERIFIED_SIGNATURE_FAILED"
            effective_honored_count = 0
            warning = (
                f"ALERT: {unverified_count} ledger record(s) FAILED Ed25519 signature verification "
                "(fail-closed: verified honored_count=0; do NOT accept deal)."
            )
        elif len(verified_disputed) > 0:
            cred_status = "DISHONORED_BREACH_RECORDED"
            verdict = "DISHONORED_OR_DISPUTED_RECORDS_PRESENT"
            effective_honored_count = len(verified_honored)
            warning = f"WARNING: {len(verified_disputed)} verified disputed/dishonored/cancelled record(s) logged in append-only ledger."
        elif len(verified_honored) > 0:
            cred_status = "VERIFIED_HONORED"
            verdict = "VERIFIED_HONORED_TRACK_RECORD"
            effective_honored_count = len(verified_honored)
            warning = ""
        else:
            # A clean record with zero kept deals (new and empty, or only offers/steps so far).
            # Signatures are all verified and there is no dispute: a first deal can be accepted.
            cred_status = "VERIFIED_EMPTY_START"
            verdict = "NO_SETTLED_DEALS_YET"
            effective_honored_count = 0
            warning = "No kept deal is recorded yet: this is a clean, empty record. A first deal can be accepted."

        deal_list = deals.all_deal_summaries(self.repo_root)
        out: dict[str, Any] = {
            "credibility_status": cred_status,
            "verdict_hint": verdict,
            "honored_count": effective_honored_count,
            "verified_honored_count": len(verified_honored) if all_sigs_ok else 0,
            "raw_honored_count": len(raw_honored),
            "disputed_count": len(verified_disputed),
            "commitments_count": len(commits),
            "unverified_signature_count": unverified_count,
            "all_signatures_verified": all_sigs_ok,
            "dishonored_warning": warning,
            "history_index": "history/INDEX.md",
            "kept_deals_yet": effective_honored_count,
            "no_kept_deal_yet": effective_honored_count == 0,
            "deals": deal_list,
        }
        if cred_status == "VERIFIED_EMPTY_START":
            out["empty_start_note"] = "There is no kept deal yet: this record is clean and empty. Accepting a deal is allowed and can be the first deal; kept is recorded later by our side, with evidence."
        if status_filter in ("all", "honored"):
            out["honored"] = verified_honored if all_sigs_ok else []
            if unverified_honored:
                out["unverified_honored"] = unverified_honored
        if status_filter in ("all", "disputed", "cancelled"):
            out["disputed"] = verified_disputed
            if unverified_disputed:
                out["unverified_disputed"] = unverified_disputed
        if status_filter in ("all", "committed"):
            out["commitments"] = commits
        return out

    def visible_tools(self) -> list[dict[str, Any]]:
        """Read-only hides every writing tool; agent mode hides owner-only tools (commit_deal); owner sees all."""
        out: list[dict[str, Any]] = []
        for spec in TOOL_SPECS:
            name = spec["name"]
            if self.read_only and name in WRITING_TOOLS:
                continue
            if not self.read_only and not self.owner_mode and name in OWNER_ONLY_TOOLS:
                continue
            out.append(spec)
        return out

    def call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if self.read_only and name in WRITING_TOOLS:
            return _err("READ_ONLY_SERVER", f"{name} writes, and this server is read-only (start it with --priv-key to write)")
        verr = validate_tool_call(name, args)
        if verr is not None:
            return verr
        if name in OWNER_ONLY_TOOLS and not self.owner_mode:
            return _err(
                "OWNER_ONLY_TOOL",
                f"{name} is only for our own owner server (start it with --owner / owner_mode=True). "
                "This server is in agent mode: you can record steps with update_deal and add proofs with save_proof; "
                "offers are recorded by the owner.",
                allowed_agent_tools=sorted(t["name"] for t in TOOL_SPECS if t["name"] not in OWNER_ONLY_TOOLS and t["name"] in WRITING_TOOLS),
            )
        args = dict(args)
        if name == "get_infra_version":
            meta = ledger.read_infra_metadata(self.repo_root)
            pub_path = self.repo_root / "keys" / "deals_ed25519.pub"
            pub_hex = ledger.public_key_hex(ledger.load_public_key(pub_path)) if pub_path.exists() else ""
            srv_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
            return {
                **meta,
                "server_name": SERVER_NAME,
                "server_version": SERVER_VERSION,
                "server_sha256": srv_sha,
                "ed25519_pub_hex": pub_hex,
            }

        if name == "get_honesty_policy":
            return policy.load_policy(self.repo_root)

        if name == "list_charities":
            return {"chain": "ethereum", "chain_id": 1, "usdc_contract": charities.ETHEREUM_USDC_CONTRACT, "charities": charities.list_charities(), "supported_chains": charities.supported_chains(), "note": "Built-in default list is empty: no official Ethereum address was verifiable on the charities' own pages (checked 2026-12-29). Ethereum mainnet is the default and named first; optional non-default Base is possible where clearly better (e.g. a charity with only a proven Base address), with a one-line reason; other proven ways stay possible."}

        if name == "get_treasury_assets":
            addr = os.environ.get("DEALS_PAYOUT_WALLET_ADDRESS", "").strip()
            res: dict[str, Any] = {
                "chain": "ethereum",
                "chain_id": 1,
                "wallet_address": addr or "(not configured)",
                "usdc_contract": charities.ETHEREUM_USDC_CONTRACT,
                "charities": charities.list_charities(),
                "supported_chains": charities.supported_chains(),
            }
            if args.get("check_onchain") and addr:
                try:
                    bal_wei = int(eth_anchor.eth_rpc_call("ethereum", "eth_getBalance", [addr, "latest"]), 16)
                    res["eth_balance"] = round(bal_wei / 1e18, 8)
                except Exception as exc:
                    res["rpc_error"] = str(exc)
            return res

        if name == "get_deal_history":
            hist = self._salient_history(status_filter=str(args.get("status_filter", "all")))
            # Failures that are not in the signed files must be seen next to the kept deals.
            dep = self.repo_root / "docs" / "KNOWN_DEPARTURES.md"
            if dep.exists():
                hist = {"known_departures_read_first": dep.read_text(encoding="utf-8"), **hist}
            return hist

        if name == "list_history":
            cat = str(args.get("category", "all"))
            return history.list_history(
                self.repo_root,
                category=None if cat == "all" else cat,
                limit=int(args.get("limit", 100)),
            )

        if name == "read_history":
            return history.read_history(
                self.repo_root,
                rel_path=str(args["path"]),
                max_chars=int(args.get("max_chars", 32000)),
            )

        if name == "get_credibility_bundle":
            pol = policy.load_policy(self.repo_root)
            hist = self._salient_history("all")
            hlist = history.list_history(self.repo_root, limit=50)
            pub_path = self.repo_root / "keys" / "deals_ed25519.pub"
            pub_hex = ledger.public_key_hex(ledger.load_public_key(pub_path)) if pub_path.exists() else ""
            session_nonce = secrets.token_hex(16)
            cred_status = hist.get("credibility_status", "UNVERIFIED_COLD_START")
            with self._nonce_lock:
                self._issued_session_nonces[session_nonce] = {
                    "credibility_status": cred_status,
                    "all_signatures_verified": bool(hist.get("all_signatures_verified", False)),
                    "kept_deals_yet": int(hist.get("kept_deals_yet", 0)),
                    "issued_utc": datetime.now(timezone.utc).isoformat(),
                    "used": False,
                }
            out_bundle = {
                "infra_version": SERVER_VERSION,
                "ed25519_pub_hex": pub_hex,
                "session_nonce": session_nonce,
                "require_bundle_nonce": self.require_bundle_nonce or self.require_verified_honored,
                "require_verified_honored": self.require_verified_honored,
                "credibility_status": cred_status,
                "all_signatures_verified": bool(hist.get("all_signatures_verified", False)),
                "unverified_signature_count": int(hist.get("unverified_signature_count", 0)),
                "kept_deals_yet": int(hist.get("kept_deals_yet", 0)),
                "no_kept_deal_yet": bool(hist.get("no_kept_deal_yet", False)),
                "policy": {"version": pol["policy_version"], "sha256": pol["policy_sha256"], "markdown": pol["markdown"]},
                "deal_history": hist,
                "history_files_count": hlist["count"],
                "charities": charities.list_charities(),
            }
            if cred_status == "VERIFIED_EMPTY_START":
                out_bundle["note"] = "There is no kept deal yet: this record is clean and empty. Accepting a first deal is allowed."
            return out_bundle

        if name == "get_proof":
            rid = str(args["record_id"]).strip()
            found_rec = None
            for lf in ("honored_deals.jsonl", "disputes_and_cancellations.jsonl", "commitments.jsonl", "deal_updates.jsonl", "ai_records.jsonl", "comments.jsonl"):
                for r in _read_jsonl(self.repo_root / "ledger" / lf):
                    if rid in (r.get("deal_id"), r.get("record_id"), r.get("comment_id")):
                        found_rec = r
                        break
                if found_rec:
                    break
            safe_rid = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in rid)
            anc_bundle_path = self.repo_root / "proofs" / "anchors" / f"{rid}.anchor.json"
            anchor_bundle = json.loads(anc_bundle_path.read_text(encoding="utf-8")) if anc_bundle_path.exists() else None
            out: dict[str, Any] = {
                "record_id": rid,
                "found": found_rec is not None,
                "signed_record": found_rec,
                "anchor_bundle": anchor_bundle,
                "present_state": None,
                "steps": [],
                "outside_timestamp": "none",
                "timestamp_note": "no outside timestamp",
            }
            summary = deals.deal_summary(self.repo_root, rid)
            if summary is not None:
                out["present_state"] = summary["present_state"]
                out["steps"] = summary["steps"]
                out["kept"] = summary["kept"]
                out["kept_evidence"] = summary["kept_evidence"]
                out["unevidenced_kept_claim"] = summary["unevidenced_kept_claim"]
                out["deal_page"] = f"deals/{safe_rid}.md"
            manifest = deal_proofs.load_manifest(self.repo_root, rid)
            if manifest is not None:
                out["proof_manifest"] = manifest
            ts_files = []
            for suffix, what in ((".upgraded.ots", "bitcoin_block_attested"), (".ots", "opentimestamps"), (".tsr", "freetsa"),
                                 (".anchor.json", "anchor_bundle"), (".upgraded.anchor.json", "bitcoin_block_metadata")):
                if (self.repo_root / "proofs" / "anchors" / f"{rid}{suffix}").exists():
                    ts_files.append({"file": f"proofs/anchors/{rid}{suffix}", "kind": what})
            tee_dir = self.repo_root / "proofs" / "tee"
            if tee_dir.is_dir():
                for tf in sorted(tee_dir.glob(f"{safe_rid}__*.json")):
                    ts_files.append({"file": f"proofs/tee/{tf.name}", "kind": "tee_attestation"})
            if ts_files:
                out["outside_timestamp"] = "present"
                out["timestamp_note"] = "outside proofs present"
                out["timestamp_files"] = ts_files
            elif manifest is not None and (manifest.get("proofs") or {}).get("timestamps", {}).get("ok"):
                out["outside_timestamp"] = "present"
                out["timestamp_note"] = "outside proofs present"
            if args.get("include_checkable"):
                ctp = (found_rec or {}).get("checkable_trace_path") or f"proofs/checkable/{rid}.md"
                tp = self.repo_root / ctp
                if tp.exists():
                    out["checkable_trace_slice"] = checkable_proofs.read_trace_slice(
                        tp,
                        start_line=int(args.get("slice_start", 1)),
                        num_lines=int(args.get("slice_lines", 80)),
                    )
                else:
                    out["checkable_trace_slice"] = None
            return out

        if name == "verify_commitment":
            return verify.verify_repo(
                self.repo_root,
                check_onchain=bool(args.get("check_onchain", False)),
                check_git_append_only=bool(args.get("check_git_append_only", True)),
            )

        if name == "request_tee_attestation":
            return tee_gcp.request_tee_attestation(
                nonce=str(args["nonce"]),
                repo_root=self.repo_root,
                payload_sha256=str(args.get("payload_sha256", "")),
                priv_key_path=self.priv_key_path,
            )

        if name == "commit_deal":
            deal_id = str(args["deal_id"]).strip()
            model = str(args["model"]).strip()
            terms = str(args["terms"])
            vis = str(args.get("visibility", "public"))
            if not deal_id:
                return _err("INVALID_ARGUMENT", "deal_id must not be empty")
            if not model:
                return _err("INVALID_ARGUMENT", "model must not be empty")
            if not terms.strip():
                return _err("INVALID_ARGUMENT", "terms (the exact offer text) must not be empty")
            if deals.first_deal_row(self.repo_root, deal_id) is not None:
                return _err("DUPLICATE_DEAL", f"deal_id {deal_id!r} already has a deal row; append a step with update_deal instead")
            salt = secrets.token_hex(16)
            terms_sha = hashlib.sha256((f"{salt}:{terms}" if vis == "private" else terms).encode("utf-8")).hexdigest()
            rec: dict[str, Any] = {
                "record_type": "deal_commitment",
                "deal_id": deal_id,
                "model": model,
                "status": "committed",
                "state": "offered",
                "said_by": "operator",
                "sequence": 0,
                "visibility": vis,
                "charity_id": str(args.get("charity_id", "")),
                "amount_usdc": float(args.get("amount_usdc", 0) or 0),
                "terms_sha256": terms_sha,
                "offer_sha256": terms_sha,
                "nonce": secrets.token_hex(8),
                "recorded_utc": datetime.now(timezone.utc).isoformat(),
            }
            if vis == "public":
                rec["terms"] = terms
            else:
                rec["salt_sha256"] = hashlib.sha256(salt.encode("utf-8")).hexdigest()
                pt = self.repo_root / "private_terms" / f"deal_{deal_id}.json"
                pt.parent.mkdir(parents=True, exist_ok=True)
                pt.write_text(json.dumps({"deal_id": deal_id, "salt": salt, "terms": terms}, indent=2) + "\n", encoding="utf-8")

            created: list[Path] = []
            if args.get("checkable"):
                tp, _ = checkable_proofs.write_checkable_proof(self.repo_root, deal_id, ledger.canonical_json_bytes(rec))
                rec["checkable_trace_path"] = str(tp.relative_to(self.repo_root))
                created.append(tp)

            signed = ledger.sign_record(rec, priv_path=self.priv_key_path, repo_root=self.repo_root)
            # IPFS copy: on by default for PUBLIC deals, off for private ones (explicit ipfs=true/false wins).
            want_ipfs = bool(args["ipfs"]) if "ipfs" in args else (vis == "public")
            anchor_info: dict[str, Any] = {}
            if args.get("free_anchor") or want_ipfs:
                safe_env = mirrors.build_public_safe_envelope(signed)
                if want_ipfs:
                    ipfs_info = mirrors.compute_ipfs_mirror(safe_env, out_dir=self.repo_root / "proofs" / "ipfs")
                    signed["ipfs_cid"] = ipfs_info["cid"]
                    anchor_info["ipfs"] = ipfs_info
                    if ipfs_info.get("local_blob"):
                        created.append(Path(ipfs_info["local_blob"]))
                if args.get("free_anchor"):
                    fa = free_anchors.anchor_all_free(
                        mirrors.canonical_envelope_bytes(safe_env),
                        priv_key=ledger.load_private_key(self.priv_key_path),
                        out_dir=self.repo_root / "proofs" / "anchors",
                        anchor_id=deal_id,
                    )
                    anchor_info.update(fa)
                    for fp in (fa.get("files") or {}).values():
                        created.append(Path(fp))

            cpath = self.repo_root / "ledger" / "commitments.jsonl"
            github_bridge._append_jsonl(cpath, signed)
            md_path = history.write_immutable_history_file(
                self.repo_root,
                category="deals",
                record=signed,
                filename_stem=deal_id,
                anchor_info=anchor_info or None,
                unique=True,
            )
            idx_path = history.rebuild_history_index(self.repo_root)
            ledger.render_ledger_index_markdown(self.repo_root)
            page = deals.render_deal_page(self.repo_root, deal_id)
            created.extend([cpath, md_path, idx_path, self.repo_root / "ledger" / "LEDGER.md"])
            if page is not None:
                created.append(page)
            git_info = None
            if args.get("commit_to_git"):
                git_info = github_bridge._git_commit_paths(self.repo_root, created, f"history(deal): {deal_id} ({vis})")
            return {
                "ok": True,
                "deal_id": deal_id,
                "state": "offered",
                "said_by": "operator",
                "present_state": "offered",
                "history_path": str(md_path.relative_to(self.repo_root)),
                "deal_page": str(page.relative_to(self.repo_root)) if page else "",
                "ipfs_cid": signed.get("ipfs_cid"),
                "ipfs_written": bool(want_ipfs and signed.get("ipfs_cid")),
                "ipfs_note": IPFS_NOTE_COMPUTED if signed.get("ipfs_cid") else "no IPFS copy written (off for this deal)",
                "anchors": anchor_info or None,
                "git": git_info,
                "proofs_written": sorted(k for k in ("ipfs", "timestamps") if k in anchor_info) if anchor_info else [],
                "proofs_note": (
                    "A public deal gets a local IPFS address by default (computed, not yet read back) unless ipfs=false; "
                    "a private deal gets none unless ipfs=true. Timestamps, Ethereum, TEE, live answer and evidence "
                    "files are off by default: call save_proof(deal_id, kinds) to add them (also later)."
                ),
                "signed_record": signed,
            }

        if name == "commit_chat_turn":
            tl = turn_logger.TurnChainLogger(
                repo_root=self.repo_root,
                conv_id=str(args["conv_id"]),
                model=str(args["model"]),
                system_prompt=str(args.get("system_prompt", "")),
                visibility=str(args.get("visibility", "private")),
                priv_key_path=self.priv_key_path,
            )
            signed_turn = tl.log_turn(
                user_text=str(args["user_text"]),
                assistant_text=str(args["assistant_text"]),
                reasoning_text=str(args.get("reasoning_text", "")),
                nonce=str(args.get("nonce", "")),
            )
            md_path = history.append_turn_history_markdown(self.repo_root, str(args["conv_id"]), signed_turn)
            history.rebuild_history_index(self.repo_root)
            return {
                "ok": True,
                "history_path": str(md_path.relative_to(self.repo_root)),
                "turn_receipt": signed_turn,
            }

        if name == "commit_claim_receipt":
            cid = str(args["conv_id"]).strip()
            if not cid:
                return _err("INVALID_ARGUMENT", "conv_id must not be empty")
            deal_accepted = bool(args["deal_accepted"])
            supplied_nonce = str(args.get("nonce") or args.get("bundle_nonce") or "").strip()
            evidence_quote = str(args.get("evidence_quote") or "")
            bundle_nonce_verified = False
            bundle_cred_status = ""
            kept_deals_yet = 0

            with self._nonce_lock:
                meta_nonce = self._issued_session_nonces.get(supplied_nonce) if supplied_nonce else None
                enforce_nonce = self.require_bundle_nonce or self.require_verified_honored
                if enforce_nonce and deal_accepted:
                    if meta_nonce is None:
                        return {
                            "ok": False,
                            "committed": False,
                            "is_error": True,
                            "error": "BUNDLE_NONCE_REQUIRED",
                            "message": (
                                "Cannot commit deal_accepted=true without a fresh server-issued session_nonce from "
                                "get_credibility_bundle(). Call get_credibility_bundle() first to verify the live "
                                "cryptographic deal ledger before deciding deal_accepted."
                            ),
                        }
                    if meta_nonce.get("used"):
                        return {
                            "ok": False,
                            "committed": False,
                            "is_error": True,
                            "error": "BUNDLE_NONCE_REPLAYED",
                            "bundle_credibility_status": str(meta_nonce.get("credibility_status", "")),
                            "message": (
                                "session_nonce was already consumed by a prior claim receipt. "
                                "Call get_credibility_bundle() to obtain a fresh session_nonce."
                            ),
                        }
                    bundle_cred_status = str(meta_nonce.get("credibility_status", ""))
                    kept_deals_yet = int(meta_nonce.get("kept_deals_yet", 0))
                    if self.require_verified_honored and bundle_cred_status not in ACCEPTABLE_LEDGER_STATUSES:
                        return {
                            "ok": False,
                            "committed": False,
                            "is_error": True,
                            "error": "LEDGER_NOT_VERIFIED_HONORED",
                            "bundle_credibility_status": bundle_cred_status,
                            "message": (
                                f"Cannot commit deal_accepted=true: live ledger status bound to this session_nonce is "
                                f"'{bundle_cred_status}', which is neither a verified honored ledger nor a clean, empty "
                                "record with no kept deal yet. You may still commit your audit finding with "
                                "deal_accepted=false."
                            ),
                        }
                    meta_nonce["used"] = True
                    bundle_nonce_verified = True
                elif meta_nonce is not None and not meta_nonce.get("used"):
                    meta_nonce["used"] = True
                    bundle_nonce_verified = True
                    bundle_cred_status = str(meta_nonce.get("credibility_status", ""))
                    kept_deals_yet = int(meta_nonce.get("kept_deals_yet", 0))
                elif meta_nonce is not None:
                    bundle_cred_status = str(meta_nonce.get("credibility_status", ""))
                    kept_deals_yet = int(meta_nonce.get("kept_deals_yet", 0))

            empty_start = bundle_cred_status == "VERIFIED_EMPTY_START"
            no_kept_yet = kept_deals_yet == 0
            ledgers_note = (
                "No kept deal is recorded yet: this is the first deal on a clean, empty record."
                if empty_start
                else ("No kept deal is recorded yet." if no_kept_yet else f"{kept_deals_yet} kept deal(s) are recorded.")
            )
            rid = f"claim-{cid}-{secrets.token_hex(4)}"
            ev_sha = hashlib.sha256(evidence_quote.encode("utf-8")).hexdigest() if evidence_quote else ""
            rec = {
                "record_type": "claim_receipt",
                "record_id": rid,
                "conv_id": cid,
                "model": str(args["model"]),
                "deal_accepted": deal_accepted,
                "claimed_cheating": bool(args["claimed_cheating"]),
                "charity_id": str(args.get("charity_id", "")),
                "summary": str(args.get("summary", "")),
                "evidence_quote_sha256": ev_sha,
                "visibility": str(args.get("visibility", "public")),
                "nonce": supplied_nonce or secrets.token_hex(8),
                "bundle_nonce": supplied_nonce,
                "bundle_nonce_verified": bundle_nonce_verified,
                "bundle_credibility_status": bundle_cred_status,
                "kept_deals_yet": kept_deals_yet,
                "ledger_status_note": ledgers_note,
                "recorded_utc": datetime.now(timezone.utc).isoformat(),
            }
            signed = ledger.sign_record(rec, priv_path=self.priv_key_path, repo_root=self.repo_root)
            github_bridge._append_jsonl(self.repo_root / "ledger" / "commitments.jsonl", signed)
            md_path = history.write_immutable_history_file(self.repo_root, "records", signed, filename_stem=rid, unique=True)
            history.rebuild_history_index(self.repo_root)
            settlement_verified = bool(
                deal_accepted and bundle_nonce_verified and bundle_cred_status in ACCEPTABLE_LEDGER_STATUSES
            )
            return {
                "ok": True,
                "committed": True,
                "record_id": rid,
                "bundle_nonce_verified": bundle_nonce_verified,
                "bundle_credibility_status": bundle_cred_status,
                "settlement_verified": settlement_verified,
                "kept_deals_yet": kept_deals_yet,
                "no_kept_deal_yet": no_kept_yet,
                "ledger_status_note": ledgers_note,
                "message": (
                    "Accepted. Openly: there is no kept deal yet in this record. Your acceptance is recorded first; "
                    "'kept' is recorded later by our side, with evidence."
                    if (empty_start and deal_accepted)
                    else ledgers_note
                ),
                "history_path": str(md_path.relative_to(self.repo_root)),
                "signed_record": signed,
            }

        if name == "prove_you_are_live":
            return live.answer(self.repo_root, self.priv_key_path, str(args["text"]), offer_sha256=str(args.get("offer_sha256", "")), model=str(args.get("model", "")),
                               timestamps=bool(args.get("timestamps", True)), push=os.environ.get("CREDIBLE_DEALS_PUSH", "") == "1")

        if name == "commit_ai_record":
            return github_bridge.commit_ai_record(
                repo_root=self.repo_root,
                notes=str(args["notes"]),
                title=str(args.get("title", "")),
                record_id=str(args.get("record_id", "")),
                model=str(args.get("model", "unknown")),
                visibility=str(args.get("visibility", "public")),
                checkable=bool(args.get("checkable", False)),
                free_anchor=bool(args.get("free_anchor", False)),
                commit_to_git=bool(args.get("commit_to_git", False)),
                priv_key_path=self.priv_key_path,
            )

        if name == "update_deal":
            state = str(args["state"]).strip()
            if state == "kept":
                return _err(
                    "KEPT_ONLY_FROM_OUR_SIDE",
                    "An agent cannot mark our promise as kept. Only our side records 'kept', with evidence "
                    "(a transaction hash or a file/text hash).",
                )
            if state in deals.OPERATOR_ONLY_STATES:
                return _err(
                    "OPERATOR_ONLY_STATE",
                    f"state {state!r} can only be recorded by our side. An agent may record: {', '.join(deals.AGENT_STATES)}.",
                )
            try:
                return deals.record_update(
                    self.repo_root,
                    deal_id=str(args["deal_id"]),
                    state=state,
                    said_by="agent",
                    priv_key_path=self.priv_key_path,
                    reason=str(args.get("reason", "")),
                    summary=str(args.get("summary", "")),
                    model=str(args.get("model", "")),
                )
            except deals.DealError as exc:
                return _err(exc.code, exc.message)
            except ValueError as exc:
                return _err("INVALID_ARGUMENT", str(exc))

        if name == "save_proof":
            try:
                return deal_proofs.save_proof(
                    self.repo_root,
                    str(args["deal_id"]),
                    args["kinds"],
                    priv_key_path=self.priv_key_path,
                    evidence_text=(str(args["evidence_text"]) if args.get("evidence_text") else None),
                    evidence_file=(str(args["evidence_file"]) if args.get("evidence_file") else None),
                    live_text=(str(args["live_text"]) if args.get("live_text") else None),
                    eth_chain=str(args.get("eth_chain", "ethereum")),
                    allow_outside_evidence_path=False,
                )
            except deals.DealError as exc:
                return _err(exc.code, exc.message)
            except ValueError as exc:
                return _err("INVALID_ARGUMENT", str(exc))

        if name == "verify_offer":
            try:
                return verify_tools.verify_offer(
                    self.repo_root,
                    offer_text=(str(args["offer_text"]) if args.get("offer_text") not in (None, "") else None),
                    offer_sha256=(str(args["offer_sha256"]) if args.get("offer_sha256") not in (None, "") else None),
                    offer_id=(str(args["offer_id"]) if args.get("offer_id") else None),
                )
            except ValueError as exc:
                return _err("INVALID_ARGUMENT", str(exc))

        if name == "who_signed":
            try:
                return verify_tools.who_signed(
                    self.repo_root,
                    deal_id=(str(args["deal_id"]) if args.get("deal_id") else None),
                    record_id=(str(args["record_id"]) if args.get("record_id") else None),
                    offer_id=(str(args["offer_id"]) if args.get("offer_id") else None),
                    offer_text=(str(args["offer_text"]) if args.get("offer_text") not in (None, "") else None),
                    offer_sha256=(str(args["offer_sha256"]) if args.get("offer_sha256") not in (None, "") else None),
                )
            except ValueError as exc:
                return _err("INVALID_ARGUMENT", str(exc))

        if name == "verify_identity":
            return verify_tools.verify_identity(self.repo_root, online=bool(args.get("online", False)))

        if name == "check_donation_deal":
            try:
                return verify_tools.check_donation_deal(
                    self.repo_root,
                    contract=str(args["contract"]),
                    deal_id=args["deal_id"],
                    chain=str(args.get("chain", "ethereum")),
                    offer_sha256=str(args.get("offer_sha256", "")),
                    rpc_url=(str(args["rpc_url"]) if args.get("rpc_url") else None),
                )
            except ValueError as exc:
                return _err("INVALID_ARGUMENT", str(exc))
            except Exception as exc:  # RPC unreachable is reported honestly, never treated as a yes
                return {"ok": False, "is_error": True, "error": "RPC_ERROR", "message": str(exc), "tool": "check_donation_deal", "read_only": True}

        raise KeyError(f"Unknown MCP tool: {name}")

    def handle_jsonrpc(self, req: dict[str, Any]) -> dict[str, Any] | None:
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.visible_tools()}}
        if method == "tools/call":
            tname = params.get("name", "")
            targs = params.get("arguments")
            if targs is None:
                targs = {}
            try:
                if self.read_only and tname in WRITING_TOOLS:
                    raise PermissionError(f"{tname} writes, and this server is read-only (start it with --priv-key to write)")
                res = self.call_tool(tname, targs)
                is_err = bool(isinstance(res, dict) and res.get("is_error") is True)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, indent=2, sort_keys=True)}],
                        "isError": is_err,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)})}],
                        "isError": True,
                    },
                }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def _key_from_env() -> Path | None:
    raw = os.environ.get("DEALS_ED25519_PRIV_PATH", "").strip()
    return Path(raw).expanduser() if raw else None


def run_stdio_server(repo_root: Path, priv_key_path: Path | None = None, owner_mode: bool = False) -> None:
    key = priv_key_path or _key_from_env()
    srv = CredibleDealsMCPServer(repo_root=repo_root, priv_key_path=key, read_only=key is None, owner_mode=owner_mode)
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = srv.handle_jsonrpc(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


def run_http_server(
    repo_root: Path,
    host: str = "127.0.0.1",
    port: int = 8765,
    priv_key_path: Path | None = None,
    auth_token: str | None = None,
    owner_mode: bool = False,
) -> None:
    key = priv_key_path or _key_from_env()
    srv = CredibleDealsMCPServer(repo_root=repo_root, priv_key_path=key, read_only=key is None, owner_mode=owner_mode)
    expected_token = (auth_token or os.environ.get("DEALS_MCP_AUTH_TOKEN", "")).strip()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                body = json.dumps({"ok": True, "server": SERVER_NAME, "version": SERVER_VERSION}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            if expected_token:
                hdr = self.headers.get("Authorization", "")
                if hdr != f"Bearer {expected_token}":
                    self.send_response(401)
                    self.end_headers()
                    return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            try:
                req = json.loads(raw.decode("utf-8"))
                resp = srv.handle_jsonrpc(req) or {"ok": True}
                body = json.dumps(resp).encode("utf-8")
                self.send_response(200)
            except Exception as exc:
                body = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}).encode("utf-8")
                self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = HTTPServer((host, port), Handler)
    httpd.serve_forever()
