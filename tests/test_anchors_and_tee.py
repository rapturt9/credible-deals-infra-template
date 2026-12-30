"""Unit tests for pure-Python EVM primitives, charities, free-anchor verifiers, and SEV-SNP report verifier."""

from __future__ import annotations

import datetime
import hashlib
import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

from credible_deals_infra import charities, eth_anchor, free_anchors, tee_gcp


def test_eth_keccak_secp256k1_and_charities() -> None:
    assert eth_anchor.keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert eth_anchor.keccak256(b"transfer(address,uint256)").hex()[:8] == "a9059cbb"
    addr = eth_anchor.address_from_private_key("0x" + "00" * 31 + "01")
    assert addr == "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
    raw_tx, tx_hash = eth_anchor.sign_eip1559_tx(
        chain_id=1,
        nonce=0,
        max_priority_fee_per_gas=1000,
        max_fee_per_gas=2000,
        gas_limit=30000,
        to_address=addr,
        value_wei=0,
        data=eth_anchor.build_anchor_calldata("deal", "ab" * 32, "deal-1"),
        private_key_hex="0x" + "00" * 31 + "01",
    )
    assert raw_tx[0] == 0x02 and tx_hash.startswith("0x") and len(tx_hash) == 66

    # Defaults: Ethereum mainnet (chain 1), named first; Sepolia (11155111) for tests. Other proven ways stay possible where clearly better.
    assert eth_anchor.CHAIN_CONFIG["ethereum"]["chain_id"] == 1
    assert eth_anchor.CHAIN_CONFIG["sepolia"]["chain_id"] == 11155111
    assert eth_anchor.resolve_chain("eth") == "ethereum"
    assert eth_anchor.CHAIN_CONFIG["ethereum"]["usdc_contract"] == "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
    assert eth_anchor.CHAIN_CONFIG["base"]["chain_id"] == 8453
    assert eth_anchor.CHAIN_CONFIG["base"]["usdc_contract"] == "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
    assert eth_anchor.resolve_chain("base") == "base"  # optional non-default
    import inspect
    assert inspect.signature(eth_anchor.anchor_digest_onchain).parameters["chain"].default == "ethereum"
    assert inspect.signature(eth_anchor.verify_anchor_tx).parameters["chain"].default == "ethereum"
    reg = charities.verify_charity_registry(check_onchain=False)
    # None of the four old entries had a verifiable Ethereum address on the charity's own official page.
    assert reg["ok"] is True and reg["chain"] == "ethereum" and reg["chain_id"] == 1
    assert reg["usdc_contract"] == "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
    assert len(reg["charities"]) == 0
    from credible_deals_infra import eas_attestation
    assert eas_attestation.MAINNET["eas"] == "0xA1207F3BBa224E2c9c3c6D5aF63D0eb1582Ce587"
    assert eas_attestation.MAINNET["schema_registry"] == "0xA7b39296258348C78294F95B872b282326A97BDF"
    assert eas_attestation.SEPOLIA["eas"] == "0xC2679fBD37d54388Ce493F1DB75320D236e1815e"
    off = eas_attestation.build_offchain_attestation("ab"*32, "deal", "deal-1")
    assert off["mode"] == "signed_offchain" and off["chain_id"] == 1 and len(off["digest"]) == 66


def test_ots_and_freetsa_structural_verifiers() -> None:
    digest = hashlib.sha256(b"credible-deals-test").digest()
    fake_ots = (
        free_anchors.OTS_HEADER_MAGIC
        + free_anchors.OTS_MAJOR_VERSION
        + free_anchors.OTS_OP_SHA256
        + digest
        + b"\x00" + b"\x83\xdf\xe3\x0d\x2e\xf9\x0c\x8e" + b"\x05hello"
    )
    ok, msg = free_anchors.verify_ots_proof(fake_ots, digest.hex())
    assert ok is True and "pending_calendar" in msg
    ok_bad, _ = free_anchors.verify_ots_proof(fake_ots, "00" * 32)
    assert ok_bad is False

    tsq = free_anchors.build_rfc3161_tsq_sha256(digest, nonce=1234567)
    assert tsq[0] == 0x30 and digest in tsq


def test_sev_snp_binary_report_parser_and_vcek_p384_verification() -> None:
    vcek_key = ec.generate_private_key(ec.SECP384R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic AMD VCEK")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(vcek_key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(vcek_key, hashes.SHA384())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    report = bytearray(1184)
    struct.pack_into("<IIQ", report, 0, 2, 1, 0x30000)
    rd32 = hashlib.sha256(b"nonce|policy|server").digest()
    meas = bytes(range(48))
    report[80:112] = rd32
    report[144:192] = meas
    sig_der = vcek_key.sign(bytes(report[:672]), ec.ECDSA(hashes.SHA384()))
    r, s = decode_dss_signature(sig_der)
    report[672 : 672 + 48] = r.to_bytes(48, "little")
    report[744 : 744 + 48] = s.to_bytes(48, "little")

    ok, parsed, errs = tee_gcp.verify_sev_snp_report(
        bytes(report),
        expected_report_data_first32_hex=rd32.hex(),
        expected_measurement_hex=meas.hex(),
        vcek_cert_pem=cert_pem,
    )
    assert ok is True and parsed["vcek_signature_verified"] is True and errs == []

    report[150] ^= 0xFF
    ok2, _, errs2 = tee_gcp.verify_sev_snp_report(
        bytes(report),
        expected_report_data_first32_hex=rd32.hex(),
        expected_measurement_hex=meas.hex(),
        vcek_cert_pem=cert_pem,
    )
    assert ok2 is False and len(errs2) >= 2
