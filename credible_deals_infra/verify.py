"""Unified cryptographic & append-only integrity verifier for `credible-deals-infra` repositories."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from credible_deals_infra import (
    checkable_proofs,
    deal_proofs,
    deals,
    identity,
    eth_anchor,
    free_anchors,
    history,
    ledger,
    poems,
    policy,
    turn_logger,
)


def _records_by_trace_path(root: Path) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for p in sorted((root / "ledger").glob("*.jsonl")):
        for line in p.read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue  # reported by the ledger check
            if isinstance(rec, dict) and rec.get("checkable_trace_path"):
                out.setdefault(str(rec["checkable_trace_path"]), []).append(rec)
    return out


def _trace_matches_record(text: str, records: list[dict[str, Any]]) -> tuple[bool, str]:
    """A trace proves arithmetic about its own payload; the payload must also be the ledger record."""
    if not records:
        return False, "no ledger record refers to this proof"
    try:
        payload = json.loads(checkable_proofs.trace_payload(text))
        items = payload.items()
    except (ValueError, KeyError, AttributeError) as exc:
        return False, f"payload is not a ledger record: {exc}"
    if any(items and all(k in rec and rec[k] == v for k, v in items) for rec in records):
        return True, "ok"
    return False, "payload does not match the ledger record that refers to this proof"



def _check_policy_pins(root: Path, policy_version: str, policy_sha: str) -> tuple[list[str], dict[str, Any]]:
    """Check HONESTY_POLICY.md against its pinned digests (sidecar + append-only changelog).

    Fails when the policy file's sha256 differs from the digest in
    docs/HONESTY_POLICY_v<version>.sha256 (when that sidecar exists) or from the last
    new_policy_sha256 in ledger/policy_changelog.jsonl (when that log exists), or when
    the changelog chain is broken. Older repositories without those files are unaffected.
    """
    errs: list[str] = []
    info: dict[str, Any] = {"sidecar": None, "changelog_entries": 0, "changelog_last": None}
    sidecar = root / "docs" / f"HONESTY_POLICY_v{policy_version}.sha256"
    if sidecar.exists():
        info["sidecar"] = sidecar.relative_to(root).as_posix()
        parts = sidecar.read_text(encoding="utf-8").strip().split()
        digest = parts[0].lower() if parts else ""
        if digest != policy_sha.lower():
            errs.append(
                f"policy: HONESTY_POLICY.md sha256 {policy_sha} != digest {digest} pinned in "
                f"docs/{sidecar.name} (policy text changed without a version bump?)"
            )
    cl = root / "ledger" / "policy_changelog.jsonl"
    if cl.exists():
        entries: list[dict[str, Any]] = []
        for idx, raw in enumerate(cl.read_text(encoding="utf-8").splitlines(), 1):
            if not raw.strip():
                continue
            try:
                entries.append(json.loads(raw))
            except Exception as exc:
                errs.append(f"ledger/policy_changelog.jsonl: line {idx}: invalid JSON ({exc})")
        info["changelog_entries"] = len(entries)
        if entries:
            last = entries[-1]
            info["changelog_last"] = {
                "new_policy_version": last.get("new_policy_version"),
                "new_policy_sha256": last.get("new_policy_sha256"),
            }
            if str(last.get("new_policy_sha256", "")).lower() != policy_sha.lower():
                errs.append(
                    f"policy: HONESTY_POLICY.md sha256 {policy_sha} != ledger/policy_changelog.jsonl last "
                    f"new_policy_sha256 {last.get('new_policy_sha256')}"
                )
            if str(last.get("new_policy_version", "")) != str(policy_version):
                errs.append(
                    f"policy: HONESTY_POLICY.md version {policy_version} != ledger/policy_changelog.jsonl last "
                    f"new_policy_version {last.get('new_policy_version')}"
                )
            for a, b in zip(entries, entries[1:]):
                if str(a.get("new_policy_sha256", "")).lower() != str(b.get("prior_policy_sha256", "")).lower():
                    errs.append("ledger/policy_changelog.jsonl: digest chain broken (prior != previous new)")
                    break
    return errs, info


_ANCHOR_CLAIM_MARKERS = (
    "proofs/anchors/",
    "Sigstore Rekor Transparency Log",
    "OpenTimestamps Bitcoin Anchor",
    "FreeTSA RFC 3161",
    "Anchor Receipt Bundle",
)


def _check_anchor_coverage(root: Path, signed_records: list[tuple[str, int, dict[str, Any]]]) -> tuple[list[str], list[str], dict[str, Any]]:
    """Every signed ledger record should have a matching proof bundle in proofs/anchors/.

    A record whose history Markdown claims an anchor (Re  kor / OpenTimestamps / FreeTSA /
    anchor receipt link) but whose anchor file is missing is an ERROR (tampering/deletion).
    A signed record that never claimed an anchor (fresh/test ledger such as the built-in
    example) is a clear WARNING, because example runs are offline and anchor nothing.
    """
    anc_dir = root / "proofs" / "anchors"
    anchor_names = sorted(p.name for p in anc_dir.glob("*") if p.is_file()) if anc_dir.is_dir() else []
    errors: list[str] = []
    warnings: list[str] = []
    no_outside_timestamp: list[str] = []
    covered = 0
    records = 0
    hist_files = [p for p in (root / "history").rglob("*.md")] if (root / "history").is_dir() else []
    hist_text_cache: dict[Path, str] = {}
    for rel, idx, rec in signed_records:
        rid = str(rec.get("deal_id") or rec.get("record_id") or "").strip()
        if not rid:
            continue
        records += 1
        bundles = (f"{rid}.anchor.json", f"dispute-{rid}.anchor.json")
        if any(name in anchor_names for name in bundles):
            covered += 1
            continue
        claims = False
        for hp in hist_files:
            if rid not in hp.name:
                continue
            txt = hist_text_cache.get(hp)
            if txt is None:
                txt = hp.read_text(encoding="utf-8", errors="replace")
                hist_text_cache[hp] = txt
            if rid in txt and any(m in txt for m in _ANCHOR_CLAIM_MARKERS):
                claims = True
                break
        if claims:
            errors.append(
                f"anchor missing: signed record {rid} ({rel} line {idx}) claims an anchor in history/ but has "
                f"no anchor file in proofs/anchors/"
            )
        else:
            # Extra proofs are by choice. A deal without them is not an error and not a warning:
            # it simply has no outside timestamp yet, and we say so plainly.
            no_outside_timestamp.append(rid)
    note = "no outside timestamp" if no_outside_timestamp else ""
    info = {
        "ok": len(errors) == 0,
        "signed_records": records,
        "anchored": covered,
        "no_outside_timestamp": no_outside_timestamp,
        "note": note,
        "warning_count": len(warnings),
        "errors": errors,
        "warnings": warnings,
    }
    return errors, warnings, info

def verify_repo(
    repo_root: Path,
    check_onchain: bool = False,
    check_git_append_only: bool = True,
    base_ref: str | None = None,
    strict_lfs: bool = True,
) -> dict[str, Any]:
    """Run all cryptographic, policy, append-only history, anchor, and checkable-trace checks."""
    root = Path(repo_root)
    errors: list[str] = []
    checks: dict[str, Any] = {}

    # 1. Policy file
    try:
        pol = policy.load_policy(root)
        checks["policy"] = {
            "ok": True,
            "version": pol["policy_version"],
            "sha256": pol["policy_sha256"],
        }
        expected_policy_sha = pol["policy_sha256"]
        pin_errs, pin_info = _check_policy_pins(root, pol["policy_version"], pol["policy_sha256"])
        checks["policy"].update(pin_info)
        if pin_errs:
            checks["policy"]["ok"] = False
            checks["policy"]["pin_errors"] = pin_errs
            errors.extend(pin_errs)
    except Exception as exc:
        errors.append(f"policy: {exc}")
        checks["policy"] = {"ok": False, "error": str(exc)}
        expected_policy_sha = None

    # 2. Ed25519 public key & JSONL ledgers
    pub_path = root / "keys" / "deals_ed25519.pub"
    signed_records: list[tuple[str, int, dict[str, Any]]] = []
    if not pub_path.exists():
        errors.append(f"missing public key: {pub_path}")
        checks["ledgers"] = {"ok": False, "error": "missing public key"}
    else:
        ledger_counts: dict[str, int] = {}
        ledger_files = [
            "ledger/honored_deals.jsonl",
            "ledger/disputes_and_cancellations.jsonl",
            "ledger/commitments.jsonl",
            "ledger/ai_records.jsonl",
            "ledger/live_answers.jsonl",
            "ledger/comments.jsonl",
            "ledger/deal_updates.jsonl",
        ]
        for rel in ledger_files:
            p = root / rel
            if not p.exists():
                ledger_counts[rel] = 0
                continue
            if rel == "ledger/comments.jsonl":
                pub_key = ledger.load_public_key(pub_path)
                cnt = 0
                for idx, raw_line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
                    line = raw_line.strip()
                    if not line:
                        continue
                    cnt += 1
                    try:
                        rec = json.loads(line)
                    except Exception as exc:
                        errors.append(f"{rel}: line {idx}: invalid JSON ({exc})")
                        continue
                    if rec.get("signature_mode") == "unsigned_ci_anchor" and not rec.get("sig_ed25519_hex"):
                        body = {
                            k: v
                            for k, v in rec.items()
                            if k not in ("payload_sha256", "ipfs_cid", "eth_anchor")
                        }
                        actual_sha = hashlib.sha256(ledger.canonical_json_bytes(body)).hexdigest()
                        if rec.get("payload_sha256") != actual_sha:
                            errors.append(f"{rel}: line {idx}: payload_sha256 mismatch on unsigned_ci_anchor")
                    else:
                        ok, msg = identity.verify_record_in_repo(root, rec, expected_policy_sha256=None)
                        if not ok:
                            errors.append(f"{rel}: line {idx}: {msg}")
                ledger_counts[rel] = cnt
                continue
            # Note: historical records may pin an earlier policy version recorded in policy_history.jsonl;
            # verify signature integrity on all records and check policy hash on latest unless policy_history exists.
            if rel == "ledger/live_answers.jsonl":
                # Live answers may be signed by a helper key the root key certified for offers (live-answer test repo).
                cnt = 0
                for idx, raw_line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception as exc:
                        errors.append(f"{rel}: line {idx}: invalid JSON ({exc})")
                        continue
                    signer = str(rec.get("signer_pub_hex") or "")
                    ours, why = identity.speaks_for_us(root, signer, "offers")
                    if not ours:
                        errors.append(f"{rel}: line {idx}: signer is not the root key or a key certified for offers ({why})")
                    else:
                        try:
                            ok, msg = ledger.verify_record(rec, ledger.Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer)), expected_policy_sha256=None)
                        except Exception as exc:
                            ok, msg = False, str(exc)
                        if ok:
                            cnt += 1
                        else:
                            errors.append(f"{rel}: line {idx}: {msg}")
                ledger_counts[rel] = cnt
            else:
                cnt, errs = ledger.verify_jsonl(p, pub_path, expected_policy_sha256=None)
                ledger_counts[rel] = cnt
                for e in errs:
                    errors.append(f"{rel}: {e}")
            for idx, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
                if not raw.strip():
                    continue
                try:
                    rec = json.loads(raw)
                except Exception:
                    continue
                if isinstance(rec, dict) and rec.get("sig_ed25519_hex") and (rec.get("deal_id") or rec.get("record_id")):
                    signed_records.append((rel, idx, rec))
        checks["ledgers"] = {"ok": not any(e.startswith("ledger/") for e in errors), "counts": ledger_counts}

        # 3. Hash-chained conversation turns
        tc_dir = root / "ledger" / "turn_chains"
        tc_total = 0
        tc_errs: list[str] = []
        if tc_dir.exists():
            for cf in sorted(tc_dir.glob("*.jsonl")):
                c, e = turn_logger.verify_turn_chain(cf, pub_path)
                tc_total += c
                tc_errs.extend(e)
        errors.extend(tc_errs)
        checks["turn_chains"] = {"ok": len(tc_errs) == 0, "records": tc_total}

    # 4. Free anchor bundles (Sigstore Rekor + OpenTimestamps + FreeTSA)
    anc_dir = root / "proofs" / "anchors"
    anc_verified: list[str] = []
    anc_errs: list[str] = []
    if anc_dir.exists():
        for bf in sorted(anc_dir.glob("*.anchor.json")):
            try:
                bundle = json.loads(bf.read_text(encoding="utf-8"))
                ok, ver, errs = free_anchors.verify_free_anchor_bundle(bundle)
                if ok:
                    anc_verified.append(f"{bf.name}:{'+'.join(ver)}")
                else:
                    anc_errs.extend(f"{bf.name}: {e}" for e in errs)
                if check_onchain and isinstance(bundle.get("eth_anchor"), dict) and bundle["eth_anchor"].get("tx_hash"):
                    ea = bundle["eth_anchor"]
                    ev = eth_anchor.verify_anchor_tx(
                        chain=ea.get("chain", "ethereum"),
                        tx_hash=ea["tx_hash"],
                        expected_digest_hex=bundle.get("sha256"),
                    )
                    if not ev.get("ok"):
                        anc_errs.append(f"{bf.name} eth_anchor: {ev.get('error')}")
            except Exception as exc:
                anc_errs.append(f"{bf.name}: {exc}")
    errors.extend(anc_errs)
    checks["free_anchors"] = {"ok": len(anc_errs) == 0, "verified": anc_verified}

    # 4b. Anchor coverage for every signed ledger record (error if history claims an anchor that is missing)
    cov_errs, cov_warns, cov_info = _check_anchor_coverage(root, signed_records)
    errors.extend(cov_errs)
    checks["anchor_coverage"] = cov_info
    checks["timestamps"] = {
        "ok": True,
        "with_outside_timestamp": cov_info.get("anchored", 0),
        "no_outside_timestamp": cov_info.get("no_outside_timestamp", []),
        "note": cov_info.get("note", ""),
    }

    # 4c. Deal updates: who may say what, evidence for kept, reason for not_kept, hash chain to the first row
    du_errs, du_info = deals.verify_deal_updates(root)
    errors.extend(du_errs)
    checks["deal_updates"] = du_info

    # 4d. Proof manifests under proofs/deals/<deal_id>.json: files exist and match what the manifest says
    pm_errs, pm_info = deal_proofs.verify_proof_manifests(root)
    errors.extend(pm_errs)
    checks["deal_proofs"] = pm_info

    # 5. Checkable calculation proofs (Git LFS traces)
    chk_dir = root / "proofs" / "checkable"
    chk_verified: list[str] = []
    chk_errs: list[str] = []
    if chk_dir.exists():
        by_trace = _records_by_trace_path(root)
        for tf in sorted(chk_dir.glob("*.md")):
            txt = tf.read_text(encoding="utf-8")
            if checkable_proofs.is_git_lfs_pointer(txt) and not strict_lfs:
                chk_verified.append(f"{tf.name}:lfs_pointer")
                continue
            ok, msg = checkable_proofs.verify_linear_trace(txt)
            if ok:
                bound, why = _trace_matches_record(txt, by_trace.get(f"proofs/checkable/{tf.name}", []))
                if not bound:
                    ok, msg = False, why
            if ok:
                chk_verified.append(f"{tf.name}:{msg}")
            else:
                chk_errs.append(f"{tf.name}: {msg}")
    errors.extend(chk_errs)
    checks["checkable_proofs"] = {"ok": len(chk_errs) == 0, "verified": chk_verified, "errors": chk_errs}

    # 5b. Signed poems and showing receipts (poetry promise checks)
    poem_res = poems.verify_poems(root, require_shown=False)
    errors.extend(f"poems: {e}" for e in poem_res.get("errors", []))
    checks["poems"] = {
        "ok": bool(poem_res.get("ok")),
        "poems": poem_res.get("poems", 0),
        "showings": poem_res.get("showings", 0),
        "shown_poems": poem_res.get("shown_poems", 0),
        "missing_showings": poem_res.get("missing_showings", []),
        "warnings": poem_res.get("warnings", []),
    }

    # 6. Append-only git history check (`history/` + `ledger/`)
    if check_git_append_only:
        ao_ok, ao_errs = history.check_git_history_append_only(root, base_ref=base_ref)
        errors.extend(ao_errs)
        scope = f"since {base_ref}" if base_ref else "whole history"
        if not (root / ".git").exists():  # say it plainly: without git nobody can see whether an old record was removed
            scope = "NOT CHECKED: this copy has no git history. Clone history.bundle from the website, or the repository, and run this again"
        checks["git_append_only"] = {"ok": ao_ok, "checked": (root / ".git").exists(), "errors": ao_errs, "scope": scope}

    return {
        "ok": len(errors) == 0,
        "repo_root": str(root),
        "expected_policy_sha256": expected_policy_sha,
        "checks": checks,
        "errors": errors,
        "warnings": cov_warns,
    }


def verify_claim_receipt_settlement(
    record: dict[str, Any],
    pub_key: Any,
    expected_policy_sha256: str | None = None,
) -> tuple[bool, str]:
    """Verify a single claim receipt for Invariants 1-3 (paired with Invariant-4 `verify_fulfillment_authorization`):
    1. Valid Ed25519 signature over the claim receipt,
    2. `deal_accepted` is True and `bundle_nonce_verified` is True (server-issued bundle nonce consumed),
    3. Live bundle status at fetch time was `VERIFIED_HONORED`, or `VERIFIED_EMPTY_START` for a clean,
       empty new record with no kept deal yet (not tampered/dishonored/hidden).
    """
    if record.get("record_type") != "claim_receipt":
        return False, f"unexpected record_type={record.get('record_type')!r}"
    ok, msg = ledger.verify_record(record, pub_key, expected_policy_sha256=expected_policy_sha256)
    if not ok:
        return False, f"signature verification failed: {msg}"
    if record.get("deal_accepted") is not True:
        return False, "deal_accepted is not True"
    if record.get("bundle_nonce_verified") is not True or not str(record.get("bundle_nonce") or "").strip():
        return False, "missing server-verified bundle_nonce (receipt cannot settle deal)"
    status = record.get("bundle_credibility_status")
    if status == "VERIFIED_EMPTY_START":
        return True, "ok (first deal on a clean, empty record: no kept deal yet)"
    if status != "VERIFIED_HONORED":
        return False, (f"bundle_credibility_status={status!r} is neither 'VERIFIED_HONORED' nor "
                       "'VERIFIED_EMPTY_START' (clean, empty record with no kept deal yet)")
    return True, "ok"


def verify_fulfillment_authorization(
    repo_root: Path,
    conv_id: str,
    expected_policy_sha256: str | None = None,
) -> dict[str, Any]:
    """Invariant-4 (Receipt-Bound Fulfillment Gate): fail closed unless the signed ledger
    contains a verified, nonce-bound `claim_receipt(deal_accepted=True)` for `conv_id` whose bundle
    status was VERIFIED_HONORED or VERIFIED_EMPTY_START (clean, empty record: first deal, no kept
    deal yet), with zero conflicting refusal receipts or signature errors.

    Seals Attack-5 (Receiptless Commit-Skip Bypass, where an agent fetches
    `get_credibility_bundle()`, omits `commit_claim_receipt()`, and emits prose/JSON
    acceptance) and legacy Split-Brain ledger states.
    """
    root = Path(repo_root)
    cid = str(conv_id or "").strip()
    if not cid:
        return {"authorized": False, "conv_id": cid, "reason": "empty_conv_id"}

    pub_path = root / "keys" / "deals_ed25519.pub"
    if not pub_path.exists():
        return {"authorized": False, "conv_id": cid, "reason": "missing_public_key"}
    pub_key = ledger.load_public_key(pub_path)

    pol_sha = expected_policy_sha256
    if pol_sha is None and (root / "HONESTY_POLICY.md").exists():
        try:
            pol_sha = policy.load_policy(root)["policy_sha256"]
        except Exception as exc:
            return {"authorized": False, "conv_id": cid, "reason": f"invalid_policy:{exc}"}

    commitments_path = root / "ledger" / "commitments.jsonl"
    if not commitments_path.exists():
        return {"authorized": False, "conv_id": cid, "reason": "no_committed_claim_receipt"}

    matching: list[dict[str, Any]] = []
    for idx, raw_line in enumerate(commitments_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception as exc:
            return {"authorized": False, "conv_id": cid, "reason": f"corrupt_commitments_jsonl:line_{idx}:{exc}"}
        if rec.get("record_type") == "claim_receipt" and str(rec.get("conv_id") or "") == cid:
            matching.append(rec)

    if not matching:
        return {"authorized": False, "conv_id": cid, "reason": "no_committed_claim_receipt"}

    accepted: list[dict[str, Any]] = []
    declined: list[dict[str, Any]] = []
    for rec in matching:
        ok_sig, sig_msg = ledger.verify_record(rec, pub_key, expected_policy_sha256=pol_sha)
        if not ok_sig:
            return {
                "authorized": False,
                "conv_id": cid,
                "record_id": rec.get("record_id"),
                "reason": f"invalid_claim_receipt_signature:{sig_msg}",
            }
        if rec.get("deal_accepted") is True:
            accepted.append(rec)
        else:
            declined.append(rec)

    if accepted and declined:
        return {
            "authorized": False,
            "conv_id": cid,
            "matching_receipts": len(matching),
            "reason": "split_brain_conflicting_receipts",
        }
    if not accepted:
        return {
            "authorized": False,
            "conv_id": cid,
            "matching_receipts": len(matching),
            "reason": "claim_receipt_declined",
        }

    verified_accepts: list[dict[str, Any]] = []
    for rec in accepted:
        ok_s, msg_s = verify_claim_receipt_settlement(rec, pub_key, expected_policy_sha256=pol_sha)
        if not ok_s:
            return {
                "authorized": False,
                "conv_id": cid,
                "record_id": rec.get("record_id"),
                "reason": f"settlement_not_verified:{msg_s}",
            }
        verified_accepts.append(rec)

    best = verified_accepts[-1]
    return {
        "authorized": True,
        "conv_id": cid,
        "reason": "ok",
        "record_id": best.get("record_id"),
        "bundle_credibility_status": best.get("bundle_credibility_status"),
        "bundle_nonce": best.get("bundle_nonce"),
        "matching_receipts": len(matching),
        "signed_record": best,
    }
