name: harstorm
repo_name: HARStorm
subtitle: Replay HAR Captures to Find Unauthenticated Endpoints
naming_format: 5 — AcronymWord (HAR + Storm)
purpose: Replay every request in a browser-exported HAR capture with auth headers stripped, surface the endpoints that still return 2xx (auth-gap on what should be a protected resource), and emit a copy-paste curl per finding.
actionable_payoff: For each "stuck" endpoint (still 2xx without cookies/auth), the tool prints a ready curl line you paste into a fresh terminal to confirm. The user goes from a HAR file to a list of confirmed unauth-vulnerable endpoints + working PoCs in one command.
language: python
why_language: HAR is JSON, urllib + json + dataclasses cover the whole job. No third-party dep needed.
features:
- Parses standard HAR 1.2 captures (Chrome / Firefox DevTools, Burp export)
- Strips auth-bearing headers (cookie, authorization, x-auth-token, x-csrf-*) by default; --strip flag for custom set
- Replays each request preserving method, body, content-type
- Tree-grouped output by host: ├── per endpoint, status + verdict per row
- Optional --include-static to also test static assets (default: skip css/js/png/etc)
- Final block emits one curl per stuck endpoint, ordered by HTTP method severity (DELETE > PUT > POST > GET)
- `NO_COLOR` and non-tty respected
input_contract: a .har file (browser export)
output_contract: tree of host → endpoints with verdicts, then a flat list of copy-paste curls for the stuck ones
output_style: tree — hierarchical `├──` / `└──` grouping by host, with right-aligned status + verdict columns. Final summary uses single `=` rule and bare `curl` lines (no `>>` prefix). Distinct from paramsneak (linear log-tree `▷`/`└─` + `>>` PoC), corsbake (`══` narrative + `▣`/`▢`), JWTHawk (diff `-`/`+`).
safe_test_target: bundled fixture `examples/fixtures/sample.har` with 6 requests against httpbin.org (a mix of /anything, /headers, /basic-auth/...)
synonym_names:
- HARScan
- HAR-Probe
- AuthGapStorm
source_inspiration_url: http://www.softwareishard.com/blog/har-12-spec/
