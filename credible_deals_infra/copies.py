"""Send the website and the repository to many places, then read each copy back and compare it.

Each place is used only when it is set up (see docs/METHODS.md), so a push never fails because of a place you do not use.
`send-copies` sends nothing public while `"public": true` is missing in site.json; places on this computer always work.

Settings (repository secrets on GitHub, or environment variables):
  IPFS_RPC_URL, IPFS_RPC_TOKEN, IPFS_GATEWAY   any Kubo compatible IPFS host or your own node; `_2` at the end for a second host
  SECOND_GIT_URL                               push address at a second code site
  IA_KEY, IA_SECRET                            Internet Archive keys (archive.org/account/s3.php)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import website

LOG = "copies/log.jsonl"
LOCAL = ("localhost", "127.0.0.1", "::1")


def _http(url: str, data: bytes | None = None, headers: dict[str, str] | None = None, timeout: int = 180) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, data=data, headers={"User-Agent": "credible-deals-copies", **(headers or {})}), timeout=timeout) as r:
        return r.read()


def _is_local(url: str) -> bool:
    return url.startswith("/") or urllib.parse.urlparse(url).hostname in LOCAL


def ipfs_add(site: Path, rpc: str, token: str = "") -> str:
    """Add the whole folder to an IPFS host and return its address (CID)."""
    mark, body = uuid.uuid4().hex, bytearray()
    for p in sorted(x for x in Path(site).rglob("*") if x.is_file()):
        name = urllib.parse.quote("site/" + p.relative_to(site).as_posix(), safe="")
        body += f'--{mark}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode() + p.read_bytes() + b"\r\n"
    body += f"--{mark}--\r\n".encode()
    head = {"Content-Type": f"multipart/form-data; boundary={mark}", **({"Authorization": "Bearer " + token} if token else {})}
    out = _http(rpc.rstrip("/") + "/api/v0/add?cid-version=1&pin=true&quieter=false", bytes(body), head)
    for line in out.decode().splitlines():
        r = json.loads(line)
        if r.get("Name") == "site":
            return str(r["Hash"])
    raise RuntimeError("the IPFS host returned no address for the folder")


def send(root: Path, site: Path, env: dict[str, str] | None = None, http: Callable[..., bytes] = _http) -> dict[str, Any]:
    root, site, env = Path(root), Path(site), dict(os.environ if env is None else env)
    cfg = json.loads((root / "site.json").read_text()) if (root / "site.json").exists() else {}
    public, results = cfg.get("public") is True, []

    def step(place: str, target: str, do: Callable[[], dict[str, Any]], missing: str = "") -> None:
        if missing:
            results.append({"place": place, "state": "not set up", "needs": missing})
        elif not public and not _is_local(target):
            results.append({"place": place, "state": "waits", "needs": '"public": true in site.json'})
        else:
            try:
                results.append({"place": place, **do()})
            except Exception as exc:  # one broken place must not stop the others; no address with a key in it is printed
                results.append({"place": place, "state": "FAILED", "why": type(exc).__name__ + (f" {exc.code}" if hasattr(exc, "code") else "")})

    for n in ("", "_2"):
        rpc, gw = env.get("IPFS_RPC_URL" + n, ""), env.get("IPFS_GATEWAY" + n) or "https://dweb.link"

        def ipfs() -> dict[str, Any]:
            cid = ipfs_add(site, rpc, env.get("IPFS_RPC_TOKEN" + n, ""))
            url = f"{gw.rstrip('/')}/ipfs/{cid}"
            c = website.check_copy(site, url)
            return {"state": "same as ours" if c["ok"] else "DIFFERENT OR NOT READABLE YET", "address": cid, "url": url, "files": c["files"], "same": c["same"]}
        step("IPFS" + (" second host" if n else ""), rpc, ipfs, "" if rpc else "IPFS_RPC_URL" + n)

    git = env.get("SECOND_GIT_URL", "")

    def second_git() -> dict[str, Any]:
        run = lambda *a: subprocess.run(["git", "-C", str(root), *a], capture_output=True, text=True)
        head = run("rev-parse", "HEAD").stdout.strip()
        ok = run("push", git, "HEAD:refs/heads/main").returncode == 0  # never forced: old history cannot be replaced
        there = run("ls-remote", git, "refs/heads/main").stdout.split()[:1]
        return {"state": "same as ours" if ok and there == [head] else "FAILED", "commit": head}
    step("second code site", git, second_git, "" if git else "SECOND_GIT_URL")

    repo, page = str(cfg.get("repo", "")).rstrip("/"), str(cfg.get("website", "")).rstrip("/")

    def heritage() -> dict[str, Any]:
        r = json.loads(http(f"https://archive.softwareheritage.org/api/1/origin/save/git/url/{repo}/", b""))
        return {"state": "asked to save", "url": f"https://archive.softwareheritage.org/browse/origin/directory/?origin_url={repo}", "answer": r.get("save_request_status")}
    step("Software Heritage", repo, heritage, "" if repo else "repo in site.json")

    def archive() -> dict[str, Any]:
        head = {"Accept": "application/json", "Authorization": f"LOW {env['IA_KEY']}:{env['IA_SECRET']}"}
        pages = [page + "/" + x for x in ("index.html", "all.txt", "proof.html", "manifest.json", "history.bundle")]
        for url in pages:
            http("https://web.archive.org/save", urllib.parse.urlencode({"url": url, "capture_outlinks": "1" if url.endswith("index.html") else "0"}).encode(), head)
        return {"state": "asked to save", "url": f"https://web.archive.org/web/{page}/index.html", "pages": len(pages)}
    step("Internet Archive", page, archive, "" if page and env.get("IA_KEY") and env.get("IA_SECRET") else "website in site.json, IA_KEY and IA_SECRET")

    bad = [r for r in results if r["state"].isupper() or r["state"] == "FAILED"]
    return {"ok": not bad, "sent_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "manifest_sha256": website.sha(site / "manifest.json"), "places": results}


def restore(source: str, out: Path) -> dict[str, Any]:
    """Rebuild all records from one copy alone: a website address, a history.bundle file, or a git address."""
    out = Path(out)
    if out.exists() and any(out.iterdir()):
        raise ValueError("the folder must be new or empty")
    with tempfile.TemporaryDirectory() as t:
        src = source
        if source.startswith(("http://", "https://")) and not source.endswith(".git"):
            src = str(Path(t) / "history.bundle")
            Path(src).write_bytes(_http(source.rstrip("/") + "/history.bundle"))
        got = subprocess.run(["git", "clone", "-q", "--", src, str(out)], capture_output=True, text=True).returncode == 0
        if got:
            # A bare remote whose default HEAD is master (or unset) clones with no checked-out files.
            head_ok = subprocess.run(["git", "-C", str(out), "cat-file", "-e", "HEAD:HONESTY_POLICY.md"], capture_output=True).returncode == 0
            if not head_ok:
                subprocess.run(["git", "-C", str(out), "fetch", "-q", "origin"], capture_output=True)
                refs = subprocess.run(["git", "-C", str(out), "for-each-ref", "--format=%(refname)", "refs/remotes/origin"], capture_output=True, text=True).stdout.split()
                ordered = [r for r in refs if r.endswith("/main")] + [r for r in refs if r.endswith("/master")] + [r for r in refs if not r.endswith("/HEAD")]
                for ref in ordered:
                    if subprocess.run(["git", "-C", str(out), "cat-file", "-e", f"{ref}:HONESTY_POLICY.md"], capture_output=True).returncode == 0:
                        branch = ref.rsplit("/", 1)[-1]
                        subprocess.run(["git", "-C", str(out), "checkout", "-q", "-B", branch, ref], capture_output=True)
                        subprocess.run(["git", "-C", str(out), "symbolic-ref", "HEAD", f"refs/heads/{branch}"], capture_output=True)
                        break
    check = subprocess.run([sys.executable, "-m", "credible_deals_infra.cli", "verify", "--repo", str(out), "--all"], capture_output=True, text=True) if got else None
    return {"ok": bool(check and check.returncode == 0), "from": source, "to": str(out), "cloned": got, "all_checks_passed": bool(check and check.returncode == 0)}


def add_commands(sub: Any) -> None:
    def sent(ns: Any) -> int:
        r = send(Path(ns.repo), Path(ns.site))
        print(json.dumps(r, indent=1))
        if ns.log:
            p = Path(ns.repo) / LOG
            p.parent.mkdir(exist_ok=True)
            with p.open("a") as f:
                f.write(json.dumps(r, sort_keys=True) + "\n")
        return 0 if r["ok"] else 1

    def restored(ns: Any) -> int:
        r = restore(ns.source, Path(ns.out))
        print(json.dumps(r, indent=1))
        return 0 if r["ok"] else 1
    p = sub.add_parser("send-copies", help="Send the website and the repository to every place that is set up, and check each copy")
    p.add_argument("--repo", default="."); p.add_argument("--site", required=True); p.add_argument("--log", action="store_true", help=f"add the result to {LOG}"); p.set_defaults(func=sent)
    p = sub.add_parser("restore-copy", help="Rebuild all records from one copy alone and check them")
    p.add_argument("--from", dest="source", required=True); p.add_argument("--out", required=True); p.set_defaults(func=restored)
