# HARStorm — Replay HAR Captures to Find Unauthenticated Endpoints

You exported a HAR from a logged-in browser session. Half the requests in there are calling endpoints the developer assumed required auth. `HARStorm` replays every request with the auth headers stripped, and tells you which ones quietly returned 200 anyway. The output is a tree of hosts and their endpoints with verdicts, then a flat list of copy-paste curls for every "stuck" finding so you can confirm in a fresh terminal and move on with the report.

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Status: active](https://img.shields.io/badge/status-active-brightgreen.svg)](#)

## Overview

The fastest way to find broken access control in a webapp is to take a HAR from a real authenticated session and replay every request without the cookies. The endpoints that return 401/403 enforce auth properly. The endpoints that still return 200 are either deliberately public (a static asset, a `/health` endpoint) or a bug.

`HARStorm` automates the boring half. It parses the HAR, strips a configurable set of auth-bearing headers (`Cookie`, `Authorization`, `X-Auth-Token`, the `X-CSRF-*` family by default), replays each request preserving method and body, and groups the results in a tree by host. The "stuck" endpoints (those that returned 2xx without auth) come back as ready curl commands sorted by HTTP method severity (DELETE before PUT before POST before GET) so you triage the scary ones first.

Static assets are skipped by default because every CSS/JS/image will obviously return 200; pass `--include-static` if you actually want to test them.

## Features

- Parses standard HAR 1.2 captures from Chrome and Firefox DevTools, plus Burp's HAR export
- Strips `Cookie`, `Authorization`, `X-Auth-Token`, `X-CSRF-*`, `X-XSRF-Token` by default; override with `--strip k1,k2,...`
- Preserves method, body, and Content-Type per request — JSON bodies stay JSON
- Tree-grouped output: hosts at the top, endpoints under each with `├──`/`└──` connectors
- Final emit block lists copy-paste curls for stuck endpoints, sorted by method severity (`DELETE` first)

## Installation

```bash
git clone https://github.com/daniyalnasir-root/HARStorm.git
cd HARStorm
python3 harstorm.py -h
```

No `pip install`. Standard library only.

## Usage

```bash
# Default: strip the common auth headers, skip static assets
python3 harstorm.py --har capture.har

# Custom strip set (also kill a bespoke csrf header)
python3 harstorm.py --har capture.har --strip "cookie,authorization,x-app-session,x-csrf"

# Test static assets too (rare, useful for misconfigured CDN paths)
python3 harstorm.py --har capture.har --include-static
```

## Command Line Options

| Flag | Required | Description |
|------|----------|-------------|
| `--har` | yes | Path to a HAR 1.2 file |
| `--strip` | no | Comma-separated header names to strip; defaults to the common auth set |
| `--include-static` | no | Also test static assets (`*.css`, `*.js`, `*.png`, etc.); default skip |
| `--timeout` | no | Per-request timeout in seconds (default 10) |

## Output Example

```
$ python3 harstorm.py --har examples/fixtures/sample.har

HARStorm  examples/fixtures/sample.har  ·  6 request(s)  ·  1 host(s)
  stripped headers: authorization, cookie, x-auth-token, x-csrf, x-csrf-token, x-xsrf-token

httpbin.org
├── GET    /anything/profile       200  STUCK     auth-gap suspect
├── GET    /anything/orders/42     200  STUCK     auth-gap suspect
├── DELETE /anything/orders/42     200  STUCK     auth-gap suspect
├── POST   /anything/comments      200  STUCK     auth-gap suspect
└── GET    /basic-auth/user/pass   401  safe      auth required

============================================================
  4 stuck endpoint(s)  ·  copy-paste curls below
============================================================

  curl -X DELETE https://httpbin.org/anything/orders/42
  curl -X POST https://httpbin.org/anything/comments -H 'Content-Type: application/json' -d '{"text":"hello"}'
  curl -X GET https://httpbin.org/anything/orders/42
  curl -X GET https://httpbin.org/anything/profile

next: paste each curl in a fresh terminal (no cookies) to confirm
```

The bundled fixture HAR lives in [`examples/fixtures/sample.har`](examples/fixtures/sample.har). Both run outputs are in [`examples/`](examples/).

## Legal Disclaimer

This tool is for authorized security testing and educational use only.
Run it only against systems you own or have explicit written permission to test.
The author accepts no liability for misuse. Unauthorized use may violate
local, state, or federal law.

## Author

Built by **Daniyal Nasir** &nbsp;·&nbsp; **Cybersecurity Consultant**, **Penetration Tester**, **VAPT Consultant**, **Bug Bounty Hunter**.

Senior **offensive security** professional with 10+ years delivering **web application penetration testing**, **API security testing**, **mobile application pentesting**, **cloud penetration testing**, and **red team engagements** for Fortune 500 enterprises and global SaaS platforms. Engagement portfolio spans the **Middle East, Asia, Europe, and North America**, with active **bug bounty hunting** and **responsible vulnerability disclosure** to leading tech companies. Certifications: **OSCP**, **LPT**, **CPENT**, **CEH**, **CISA**, **CISM**, **CASP+**.

LinkedIn: https://www.linkedin.com/in/daniyalnasir
Website:  https://www.daniyalnasir.com

## License

MIT, see [LICENSE](LICENSE).
