"""One readable website with every deal and its proof, made so that whole copies can live in many places.

`build-website` writes plain pages without scripts and with relative links only, so the same folder works on GitHub Pages,
on IPFS, in the Internet Archive or from a disk. It also writes `all.txt` (every deal and record in one text file),
`llms.txt`, all raw files, and `manifest.json` with the SHA-256 of every file. `check-copy` reads a copy anywhere and compares
each file with ours.

`site.json` in the repository (all optional): title, notice, repo, tests_until (deals recorded before this time are marked as
tests), places (list of {"name", "url"} where copies live).
"""
from __future__ import annotations

import hashlib
import html
import json
import re
import shutil
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from . import identity, ledger

RAW = ("ledger", "history", "proofs", "keys", "docs", "HONESTY_POLICY.md", "KEY_POLICY.md", "LICENSE", "infra_version.json")
CSS = "body{font:17px/1.6 system-ui,sans-serif;max-width:820px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f5f5;padding:1rem;border-radius:6px;font-size:.88em}table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.4rem;border-bottom:1px solid #ddd;vertical-align:top;overflow-wrap:anywhere}.test{background:#fff3cd;padding:.7rem 1rem;border-radius:6px}@media(prefers-color-scheme:dark){body{background:#151515;color:#eee}pre{background:#222}a{color:#8ab4f8}td,th{border-color:#444}.test{background:#4a3b00}}"
e = lambda x: html.escape(str(x if x is not None else ""))


def sha(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def _rows(root: Path, name: str) -> list[dict[str, Any]]:
    p = root / "ledger" / name
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []


def _slug(r: dict[str, Any]) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "-", str(r.get("deal_id") or r.get("record_id") or r.get("payload_sha256") or "record")).strip(".") or "record"


def _proofs(root: Path, r: dict[str, Any]) -> list[tuple[str, str]]:
    """Every proof file of this record: (what it is, path)."""
    ident, out = _slug(r), []
    a = root / "proofs" / "anchors"
    for suffix, what in ((".upgraded.ots", "Bitcoin timestamp, completed"), (".ots", "Bitcoin timestamp, as first made"), (".tsr", "FreeTSA timestamp"), (".upgraded.anchor.json", "Bitcoin block of the timestamp"), (".anchor.json", "Receipts of all timestamp services")):
        if (a / (ident + suffix)).exists():
            out.append((what, f"proofs/anchors/{ident}{suffix}"))
    if r.get("ipfs_cid") and (root / f"proofs/ipfs/{r['ipfs_cid']}.json").exists():
        out.append(("The record as stored on IPFS", f"proofs/ipfs/{r['ipfs_cid']}.json"))
    if r.get("checkable_trace_path") and (root / str(r["checkable_trace_path"])).is_file():
        out.append(("Calculation of the hash and signature, step by step", str(r["checkable_trace_path"])))
    return out


def build(root: Path, out: Path) -> dict[str, Any]:
    root, out = Path(root).resolve(), Path(out).resolve()
    if out == root or out in root.parents or (out.exists() and any(out.iterdir()) and not (out / "manifest.json").exists()):
        raise ValueError(f"{out} is not an empty folder or an earlier website")
    if out.exists():
        shutil.rmtree(out)
    (out / "deals").mkdir(parents=True)
    (out / "records").mkdir()
    cfg = json.loads((root / "site.json").read_text()) if (root / "site.json").exists() else {}
    key, title = identity.current_key(root), cfg.get("title", "Our deals with AI models")
    for name in RAW:
        src = root / name
        if src.is_dir():
            shutil.copytree(src, out / "files" / name, ignore=shutil.ignore_patterns("__pycache__", "*.pem"))
        elif src.exists():
            (out / "files").mkdir(exist_ok=True)
            shutil.copy(src, out / "files" / name)
    # the whole git history as one file, so that every copy can also show that no old record was removed
    bundle = (root / ".git").exists() and subprocess.run(["git", "-C", str(root), "-c", "pack.threads=1", "bundle", "create", "-q", str(out / "history.bundle"), "HEAD"], capture_output=True).returncode == 0

    def page(path: str, head: str, body: str) -> None:
        up = "../" * path.count("/")
        nav = f'<p><a href="{up}index.html">All deals</a> | <a href="{up}proof.html">How to check us</a> | <a href="{up}places.html">Copies of this site</a> | <a href="{up}policy.html">Honesty policy</a> | <a href="{up}all.txt">Everything as text</a></p>'
        (out / path).write_text(f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{e(head)}</title><style>{CSS}</style></head><body>{nav}<h1>{e(head)}</h1>{body}</body></html>\n', encoding="utf-8")

    deals = [("deals", "deal", r) for n in ("commitments.jsonl", "honored_deals.jsonl", "disputes_and_cancellations.jsonl") for r in _rows(root, n)]
    records = [("records", "record", r) for n in ("ai_records.jsonl", "live_answers.jsonl") for r in _rows(root, n)]
    text, lists, used = [], {"deals": [], "records": []}, set()
    for folder, kind, r in sorted(deals + records, key=lambda x: str(x[2].get("recorded_utc")), reverse=True):
        slug = _slug(r)
        while (folder, slug) in used:
            slug += "-" + str(r.get("payload_sha256", "x"))[:8]
        used.add((folder, slug))
        hidden = r.get("visibility") == "private"
        test = kind == "deal" and bool(cfg.get("tests_until")) and str(r.get("recorded_utc")) < cfg["tests_until"]
        paid = r.get("payout_tx") or r.get("payment_tx") or r.get("tx_hash")
        good = ledger.verify_record(r, identity.Ed25519PublicKey.from_public_bytes(bytes.fromhex(str(r.get("signer_pub_hex")))))[0] and r.get("signer_pub_hex") in identity.key_chain(root)[0]
        said = "Private. Only its hash is public." if hidden else str(r.get("terms") or r.get("notes") or r.get("challenge") or "")
        facts = [("Date", str(r.get("recorded_utc", ""))[:10]), ("Model", r.get("model")), ("Goes to", r.get("recipient")), ("Status in the record", r.get("status"))]
        if kind == "deal":
            facts += [("Kind", "Software test, not a real deal" if test else "Deal"), ("Payment", paid or "no payment proven")]
        facts += [("Signature", "good, by our root key" if good else "NOT GOOD"), ("SHA-256 of the record", r.get("payload_sha256")), ("Ed25519 signature", r.get("sig_ed25519_hex")), ("Our public key", r.get("signer_pub_hex"))]
        facts = [(a, b) for a, b in facts if b]
        name = r.get("title") or r.get("deal_id") or r.get("record_id") or slug
        proofs = [] if hidden else _proofs(root, r)
        raw = json.dumps(r, indent=1, sort_keys=True, ensure_ascii=False)
        body = ('<p class="test">This was a software test, not a real deal. Nothing was paid.</p>' if test else "") + f"<h2>{'What was promised' if kind == 'deal' else 'Text'}</h2><pre>{e(said)}</pre>"
        if r.get("summary") and not hidden:
            body += f"<h2>What happened</h2><pre>{e(r['summary'])}</pre>"
        body += "<h2>Proof</h2><table>" + "".join(f"<tr><th>{e(a)}</th><td>{e(b)}</td></tr>" for a, b in facts) + "</table>"
        body += "<ul>" + "".join(f'<li><a href="../files/{e(urllib.parse.quote(p))}">{e(w)}</a></li>' for w, p in proofs) + '</ul><p>What each proof means: <a href="../proof.html">how to check us</a>.</p>'
        body += "" if hidden else f"<h2>The signed record</h2><pre>{e(raw)}</pre>"
        page(f"{folder}/{slug}.html", str(name), body)
        lists[folder].append(f'<tr><td>{e(facts[0][1])}</td><td><a href="{folder}/{slug}.html">{e(name)}</a></td><td>{e(r.get("model"))}</td><td>{"test" if test else e(r.get("status") or kind)}</td><td>{e("paid" if paid else "no payment proven") if kind == "deal" else ""}</td></tr>')
        text.append(f"## {name}\n" + ("SOFTWARE TEST, NOT A REAL DEAL. NOTHING WAS PAID.\n" if test else "") + "\n".join(f"{a}: {b}" for a, b in facts) + f"\n\n{said}\n" + (f"\nWhat happened: {r['summary']}\n" if r.get("summary") and not hidden else "") + "".join(f"Proof: files/{p} ({w})\n" for w, p in proofs))

    notice = f'<p class="test">{e(cfg["notice"])}</p>' if cfg.get("notice") else ""
    head = "<tr><th>Date</th><th>Name</th><th>Model</th><th>State</th><th>Payment</th></tr>"
    page("index.html", title, notice + "<p>Every promise we made to an AI model, what happened, and the proof. Each record is signed with one key, has public timestamps, and is only added, never changed.</p>"
         + (f'<p>Source: <a href="{e(cfg["repo"])}">{e(cfg["repo"])}</a></p>' if cfg.get("repo") else "") + f"<h2>Deals</h2><table>{head}{''.join(lists['deals'])}</table><h2>Other records</h2><table>{head}{''.join(lists['records'])}</table>")
    dep = root / "docs" / "KNOWN_DEPARTURES.md"
    page("policy.html", "Honesty policy", f"<pre>{e((root / 'HONESTY_POLICY.md').read_text())}</pre>" + (f"<h1>Where we did not keep it</h1><pre>{e(dep.read_text())}</pre>" if dep.exists() else ""))
    page("proof.html", "How to check us", f"""<p>Our root public key (Ed25519): <code>{e(key)}</code></p>
<h2>What each proof means</h2><table>
<tr><th>Signature</th><td>The text was signed by the holder of our key and was not changed since.</td></tr>
<tr><th>Bitcoin timestamp</th><td>The record existed before the named Bitcoin block. We cannot write it into the past later.</td></tr>
<tr><th>FreeTSA and Rekor</th><td>Two other services, not ours, that wrote down the hash and the time.</td></tr>
<tr><th>Step by step calculation</th><td>For a model without tools: it can redo the hash and the signature check line by line.</td></tr>
<tr><th>Append-only history</th><td>The check reads the whole git history and fails if an old record was changed or removed.</td></tr>
<tr><th>Same party</th><td>One key signed all of it. Send us any random text and we sign it together with the exact state of these records.</td></tr></table>
<p>A signature shows who signed a text. It does not show that the text is true.</p>
<h2>Do it yourself</h2><pre>pip install -e .   # or: pip install git+https://github.com/YOUR_NAME/YOUR_REPO
credible-deals verify --repo . --all
credible-deals identity-verify --repo .
credible-deals who-signed --repo . --card OFFER.json
credible-deals build-website --repo . --out site
credible-deals check-copy --site site --url ANY_COPY_OF_THIS_SITE</pre>
<h2>Only this copy is left?</h2><p>The file <code>history.bundle</code> holds all records with their whole history:</p><pre>git clone history.bundle records
credible-deals verify --repo records --all</pre>""")
    places = cfg.get("places", [])
    page("places.html", "Copies of this site", "<p>The same files live in several places. If one is gone or was changed, the others show it. <code>manifest.json</code> holds the hash of every file.</p><table>"
         + "".join(f'<tr><td>{e(p["name"])}</td><td><a href="{e(p["url"])}">{e(p["url"])}</a></td></tr>' for p in places if str(p.get("url", "")).startswith("https://")) + ("" if places else "<tr><td>No copies are listed yet.</td></tr>") + "</table>")
    intro = f"# {title}\n\n" + (cfg.get("notice", "") + "\n\n" if cfg.get("notice") else "") + f"Every promise we made to an AI model, what happened, and the proof.\nRoot public key (Ed25519): {key}\n"
    (out / "all.txt").write_text(intro + f"\n{(root / 'HONESTY_POLICY.md').read_text()}\n\n" + "\n---\n\n".join(text), encoding="utf-8")
    (out / "llms.txt").write_text(intro + "\n- [Everything in one text file](all.txt)\n- [How to check us](proof.html)\n- [Copies of this site](places.html)\n- [Hash of every file](manifest.json)\n\n## Deals and records\n" + "".join(f"- [{s}]({f}/{s}.html)\n" for f, s in sorted(used)), encoding="utf-8")
    (out / ".nojekyll").write_text("")
    files = {p.relative_to(out).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.rglob("*")) if p.is_file() and p.name != ".nojekyll"}
    (out / "manifest.json").write_text(json.dumps({"schema": "credible-deals-website-v1", "root_key_hex": key, "files": files}, indent=1, sort_keys=True) + "\n")
    return {"ok": True, "out": str(out), "deals": len(lists["deals"]), "records": len(lists["records"]), "files": len(files), "git_history_included": bundle, "manifest_sha256": hashlib.sha256((out / "manifest.json").read_bytes()).hexdigest()}


def _get(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "credible-deals-copy-check"}), timeout=30) as r:
        return r.read(60_000_000)


def check_copy(site: Path, url: str, get: Callable[[str], bytes] = _get) -> dict[str, Any]:
    """Compare every file of a copy with our own build. Our manifest counts, never the one of the copy."""
    want = json.loads((Path(site) / "manifest.json").read_text())["files"]
    base, missing, changed = url.rstrip("/") + "/", [], []
    for path, sha in want.items():
        try:
            data = get(base + urllib.parse.quote(path))
        except Exception:
            missing.append(path)
            continue
        if hashlib.sha256(data).hexdigest() != sha:
            changed.append(path)
    return {"ok": bool(want) and not missing and not changed, "url": url, "files": len(want), "same": len(want) - len(missing) - len(changed), "missing": missing[:20], "changed": changed[:20]}


def add_commands(sub: Any) -> None:
    def show(o: dict[str, Any]) -> int:
        print(json.dumps(o, indent=1))
        return 0 if o["ok"] else 1
    p = sub.add_parser("build-website", help="Write the website with every deal and its proof, ready for GitHub Pages, IPFS and archives")
    p.add_argument("--repo", default="."); p.add_argument("--out", required=True); p.set_defaults(func=lambda ns: show(build(Path(ns.repo), Path(ns.out))))
    p = sub.add_parser("check-copy", help="Read a copy of the website anywhere and compare every file with ours")
    p.add_argument("--site", required=True, help="our own build"); p.add_argument("--url", required=True); p.set_defaults(func=lambda ns: show(check_copy(Path(ns.site), ns.url)))
