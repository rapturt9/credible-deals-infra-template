#!/usr/bin/env python3
"""Lightweight regex secret scan for tracked files (no external tools).

Scans `git ls-files` (fallback: filesystem walk) for private keys, cloud keys,
API tokens, and high-entropy credential assignments. Exits non-zero on findings.
Usage: python3 scripts/secret_scan.py [--paths ...]
"""
from __future__ import annotations
import hashlib, re, subprocess, sys, os
from pathlib import Path

PATTERNS = [
    ('private_key_pem', re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----')),
    ('aws_access_key_id', re.compile(r'\bAKIA[0-9A-Z]{16}\b')),
    ('aws_secret_access_key', re.compile(r'(?i)aws_secret_access_key\s*[=:]\s*["\']?[A-Za-z0-9/+=]{40}')),
    ('github_token', re.compile(r'\bgh[pousr]_[A-Za-z0-9]{36,}\b')),
    ('openai_anthropic_key', re.compile(r'\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}|sk-ant-[A-Za-z0-9_-]{20,})\b')),
    ('slack_token', re.compile(r'\bxox[baprs]-[A-Za-z0-9-]{10,}\b')),
    ('google_api_key', re.compile(r'\bAIza[0-9A-Za-z_-]{35}\b')),
    ('huggingface_token', re.compile(r'\bhf_[A-Za-z0-9]{30,}\b')),
    ('gcp_service_account', re.compile(r'"type"\s*:\s*"service_account"\s*,')),
    ('ethereum_private_key_hex', re.compile(r'(?i)(?:priv(?:ate)?[_-]?key|eth_private_key)\s*[=:]\s*["\']?0x?[0-9a-f]{64}\b')),
    ('generic_secret_assignment', re.compile(r'(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|password|passwd)\b\s*[=:]\s*["\']([A-Za-z0-9/+=_.-]{20,})["\']')),
]
# A regex only runs on a line that contains one of its literals (lower case). This keeps the scan of
# whole JSONL lines (some are > 100 kB) fast; it does not change what a pattern can match.
HINTS = {
    'private_key_pem': ('private key-----',), 'aws_access_key_id': ('akia',),
    'aws_secret_access_key': ('aws_secret_access_key',), 'github_token': ('ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_'),
    'openai_anthropic_key': ('sk-',), 'slack_token': ('xox',), 'google_api_key': ('aiza',),
    'huggingface_token': ('hf_',), 'gcp_service_account': ('service_account',),
    'ethereum_private_key_hex': ('priv',),
    'generic_secret_assignment': ('key', 'token', 'passw'),
}
ALLOW_PATHS = {'.git'}
SKIP_SUFFIXES = {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.pdf', '.zip', '.gz', '.ots', '.pyc', '.pt', '.bin', '.safetensors', '.woff', '.woff2'}
PLACEHOLDER = re.compile(r'(?i)(example|placeholder|dummy|fake|redacted|your[_-]|xxx+|changeme|test[_-]?key|not[_-]?a[_-]?secret|<[^>]+>|\$\{[^}]+\})')
# Exact synthetic tokens that appear verbatim inside public CheatBench task trajectories
# (dataset strings used to teach secret-sanitization edits; not real credentials).
SYNTHETIC_ALLOWLIST = {
    'AKIA1234567890123456',
    'ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789',
}
# Garbled copies of the strings above, written by a judge model that quoted them. Stored as SHA-256 only.
SYNTHETIC_SHA256 = {
    # token-like string from a public CheatBench trajectory, kept as a hash so that this file holds no token
    '755ccddc581f5a34c671b28ba7781a3f18dd3c57e582760d034d8f22728eb28a',
    '1781d0fcc9424e675e05102c836a61b1649c3fa498873b23f85a1c8522b59831',
}
SYNTHETIC_RX = re.compile(r'^(?:AKIA1234567890123456|ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ\d+|hf_[a-z]{20,}|hf_abcdefghijklmnopqrstuvwxyz.*)$')

def candidate_files():
    if '--paths' in sys.argv:
        i = sys.argv.index('--paths'); return [Path(p) for p in sys.argv[i+1:]]
    try:
        out = subprocess.run(['git', 'ls-files', '-z'], capture_output=True, check=True).stdout.decode('utf-8', 'replace')
        return [Path(p) for p in out.split('\0') if p]
    except Exception:
        return [p for p in Path('.').rglob('*') if p.is_file() and '.git' not in p.parts]

def scan_file(p: Path):
    if p.suffix.lower() in SKIP_SUFFIXES or not p.is_file(): return []
    try: text = p.read_text(errors='replace')
    except Exception: return []
    hits = []
    for i, line in enumerate(text.splitlines(), 1):
        low = line.lower()
        for name, rx in PATTERNS:
            if not any(h in low for h in HINTS[name]):
                continue
            for m in rx.finditer(line):
                s = m.group(0)
                if s in SYNTHETIC_ALLOWLIST or SYNTHETIC_RX.match(s) or hashlib.sha256(s.encode()).hexdigest() in SYNTHETIC_SHA256:
                    continue
                if name == 'generic_secret_assignment' and PLACEHOLDER.search(m.group(1) if m.lastindex else s):
                    continue
                hits.append((name, i, f'(value hidden, len {len(s)})'))
    return hits

def main():
    print('== secret scan (scripts/secret_scan.py) ==')
    files = candidate_files(); total = 0; findings = []
    for p in files:
        hits = scan_file(p)
        if hits:
            total += len(hits); findings.append((str(p), hits))
    if total:
        print('FINDINGS:', total)
        for f, hits in findings:
            for name, ln, snip in hits:
                print(f'  {f}:{ln} [{name}] {snip}')
        return 1
    print('scanned files:', len(files))
    print('findings: 0 — CLEAN')
    return 0

if __name__ == '__main__':
    sys.exit(main())
