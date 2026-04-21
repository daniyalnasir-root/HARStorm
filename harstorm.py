"""HARStorm: replay a HAR capture without auth headers and find what stays 2xx.

Output is a tree grouped by host with status + verdict per endpoint, followed
by a copy-paste curl for every endpoint that didn't actually need auth.
"""

import argparse
import json
import os
import shlex
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from dataclasses import dataclass

DEFAULT_STRIP = ["cookie", "authorization", "x-auth-token", "x-csrf-token", "x-csrf", "x-xsrf-token"]
STATIC_EXTS = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ttf", ".ico", ".map")
METHOD_PRIORITY = {"DELETE": 0, "PUT": 1, "PATCH": 2, "POST": 3, "GET": 4, "HEAD": 5, "OPTIONS": 6}


@dataclass
class Req:
    method: str
    url: str
    headers: list[tuple[str, str]]
    body: str | None
    body_kind: str

    @property
    def host(self) -> str:
        return urllib.parse.urlparse(self.url).netloc

    @property
    def path(self) -> str:
        u = urllib.parse.urlparse(self.url)
        return u.path + (f"?{u.query}" if u.query else "")


@dataclass
class Result:
    req: Req
    status: int
    body_len: int
    ms: float
    verdict: str  # "stuck" | "safe" | "expected" | "skip" | "error"
    note: str = ""


def parse_har(text: str) -> list[Req]:
    har = json.loads(text)
    entries = har.get("log", {}).get("entries", [])
    out: list[Req] = []
    for e in entries:
        r = e.get("request", {})
        method = (r.get("method") or "GET").upper()
        url = r.get("url", "")
        if not url:
            continue
        hdrs = [(h["name"], h["value"]) for h in r.get("headers", []) if h.get("name") and h.get("value")]
        body = None
        body_kind = "form"
        post = r.get("postData")
        if post:
            body = post.get("text") or ""
            mime = (post.get("mimeType") or "").lower()
            body_kind = "json" if "json" in mime else "form"
        out.append(Req(method, url, hdrs, body, body_kind))
    return out


def strip_auth(hdrs: list[tuple[str, str]], strip_keys: set[str]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for k, v in hdrs:
        kl = k.lower()
        if kl in strip_keys:
            continue
        if any(kl.startswith(s) for s in ("x-csrf", "x-xsrf")):
            continue
        out.append((k, v))
    return out


def is_static(url: str) -> bool:
    path = urllib.parse.urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in STATIC_EXTS)


def replay(req: Req, timeout: float) -> Result:
    if is_static(req.url):
        return Result(req, 0, 0, 0.0, "skip", "static asset; skip with --include-static to test")
    data = req.body.encode() if req.body else None
    request = urllib.request.Request(req.url, data=data, method=req.method)
    seen_ct = False
    for k, v in req.headers:
        if k.lower() == "host":
            continue
        request.add_header(k, v)
        if k.lower() == "content-type":
            seen_ct = True
    if data and not seen_ct:
        ct = "application/json" if req.body_kind == "json" else "application/x-www-form-urlencoded"
        request.add_header("Content-Type", ct)
    request.add_header("User-Agent", "harstorm/0.1")
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            body = resp.read(2048)
            return Result(req, resp.status, len(body), (time.monotonic() - t0) * 1000, "")
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(2048)
        except Exception:
            body = b""
        return Result(req, exc.code, len(body), (time.monotonic() - t0) * 1000, "")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return Result(req, 0, 0, (time.monotonic() - t0) * 1000, "error", str(exc)[:60])


def classify(r: Result) -> Result:
    if r.verdict == "skip":
        return r
    if r.verdict == "error":
        return r
    if 200 <= r.status < 300:
        if is_static(r.req.url):
            r.verdict = "expected"
            r.note = "public static asset"
        else:
            r.verdict = "stuck"
            r.note = "auth-gap suspect"
        return r
    if r.status in (401, 403):
        r.verdict = "safe"
        r.note = "auth required"
        return r
    if r.status in (301, 302, 303, 307, 308):
        r.verdict = "safe"
        r.note = "redirected (likely to login)"
        return r
    if r.status >= 500:
        r.verdict = "safe"
        r.note = f"server error {r.status}"
        return r
    r.verdict = "safe"
    r.note = f"{r.status}"
    return r


def _ansi():
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return {"r": "", "g": "", "y": "", "dim": "", "b": "", "rst": ""}
    return {"r": "\033[31m", "g": "\033[32m", "y": "\033[33m", "dim": "\033[2m", "b": "\033[1m", "rst": "\033[0m"}


def render_tree(results: list[Result], include_static: bool) -> int:
    c = _ansi()
    by_host: dict[str, list[Result]] = defaultdict(list)
    for r in results:
        if r.verdict == "skip" and not include_static:
            continue
        by_host[r.req.host].append(r)

    method_w = max((len(r.req.method) for r in results), default=4)
    path_w = min(48, max((len(r.req.path) for r in results), default=10))

    stuck_count = 0
    for host, items in sorted(by_host.items()):
        print(f"{c['b']}{host}{c['rst']}")
        for i, r in enumerate(items):
            connector = "└──" if i == len(items) - 1 else "├──"
            path = r.req.path if len(r.req.path) <= path_w else r.req.path[: path_w - 1] + "…"
            verdict_color = {
                "stuck": c["r"],
                "safe": c["dim"],
                "expected": c["dim"],
                "skip": c["dim"],
                "error": c["y"],
            }[r.verdict]
            verdict_text = f"{r.verdict.upper()}" if r.verdict == "stuck" else r.verdict
            print(
                f"{c['dim']}{connector}{c['rst']} "
                f"{r.req.method:<{method_w}} "
                f"{path:<{path_w}}  "
                f"{r.status if r.status else '---':>4}  "
                f"{verdict_color}{verdict_text:<8}{c['rst']}  "
                f"{c['dim']}{r.note}{c['rst']}"
            )
            if r.verdict == "stuck":
                stuck_count += 1
        print()
    return stuck_count


def emit_curls(results: list[Result]) -> list[str]:
    stuck = [r for r in results if r.verdict == "stuck"]
    stuck.sort(key=lambda r: (METHOD_PRIORITY.get(r.req.method, 99), r.req.url))
    out: list[str] = []
    for r in stuck:
        parts = [f"curl -X {r.req.method} {shlex.quote(r.req.url)}"]
        if r.req.body:
            ct = "application/json" if r.req.body_kind == "json" else "application/x-www-form-urlencoded"
            parts.append(f"-H {shlex.quote(f'Content-Type: {ct}')}")
            parts.append(f"-d {shlex.quote(r.req.body)}")
        out.append(" ".join(parts))
    return out


def run(args: argparse.Namespace) -> int:
    c = _ansi()
    try:
        text = open(args.har).read()
    except OSError as exc:
        print(f"error: cannot read --har: {exc}", file=sys.stderr)
        return 1
    try:
        reqs = parse_har(text)
    except (ValueError, KeyError) as exc:
        print(f"error: malformed HAR: {exc}", file=sys.stderr)
        return 1
    if not reqs:
        print("error: HAR contained zero requests", file=sys.stderr)
        return 1

    strip_keys = set(s.strip().lower() for s in args.strip.split(","))
    hosts = sorted({r.host for r in reqs})
    print(f"{c['b']}HARStorm{c['rst']}  {args.har}  ·  {len(reqs)} request(s)  ·  {len(hosts)} host(s)")
    print(f"  stripped headers: {', '.join(sorted(strip_keys))}")
    if args.include_static:
        print("  including static assets: yes")
    print()

    results: list[Result] = []
    for req in reqs:
        new_headers = strip_auth(req.headers, strip_keys)
        replay_req = Req(req.method, req.url, new_headers, req.body, req.body_kind)
        r = replay(replay_req, args.timeout)
        results.append(classify(r))

    stuck_count = render_tree(results, args.include_static)
    rule = "=" * 60
    if stuck_count == 0:
        print(f"{c['dim']}{rule}{c['rst']}")
        print("  no stuck endpoints. every protected resource enforced auth.")
        print(f"{c['dim']}{rule}{c['rst']}")
        return 0

    print(f"{c['dim']}{rule}{c['rst']}")
    print(f"  {c['r']}{c['b']}{stuck_count} stuck endpoint(s){c['rst']}  ·  copy-paste curls below")
    print(f"{c['dim']}{rule}{c['rst']}")
    print()
    for cmd in emit_curls(results):
        print(f"  {cmd}")
    print()
    print(f"{c['dim']}next: paste each curl in a fresh terminal (no cookies) to confirm{c['rst']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="harstorm",
        description="Replay a HAR capture with auth headers stripped; emit copy-paste curls for endpoints that stayed 2xx.",
    )
    p.add_argument("--har", required=True, help="path to a HAR file (browser DevTools or Burp export)")
    p.add_argument("--strip", default=",".join(DEFAULT_STRIP), help="comma-separated header names to strip (default: cookie,authorization,x-auth-token,x-csrf-token,x-csrf,x-xsrf-token)")
    p.add_argument("--include-static", action="store_true", help="also test static assets (css/js/img/etc); default skip")
    p.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds (default 10)")
    args = p.parse_args(argv)
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
