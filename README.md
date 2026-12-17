# Shipbadge: free security scan for AI-built apps

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![CI](https://github.com/shipbadge/shipbadge/actions/workflows/ci.yml/badge.svg)](https://github.com/shipbadge/shipbadge/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/shipbadge.svg)](https://www.npmjs.com/package/shipbadge)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Shipbadge%20scan-blue?logo=github)](https://github.com/marketplace/actions/shipbadge-scan)

Paste a URL, get a 0 to 100 exposure score and a ready-to-paste fix for every finding. Passive,
read-only, no signup, no API key. Built on AWS Amplify Gen 3 for the AWS "Amplify Your Ideas"
hackathon.

![Shipbadge scan result for shipbadge.com, showing a security score of 97/100 and an AI-ready score of 100/100](docs/screenshot.png)

**Try it:** <https://shipbadge.com> (or `npx shipbadge https://your-app.example`).

Only scan sites you own or are authorized to test.

## What it does

Every check is passive: Shipbadge reads what a site already serves publicly.

| Area             | What is checked                                                                                                                                                                                                                                                                                                                                                                                                       |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Secrets          | API keys, tokens, cloud keys and private key blocks in pages, JavaScript bundles and source maps the page links to (values redacted). Also secret-named public variables (`NEXT_PUBLIC_*_SECRET`, `VITE_OPENAI_API_KEY`, ...) that have a real value in the page's own `__NEXT_DATA__` or server component data. Deep-only: source maps referenced only from a script, or found by probing for a script's `.map` file |
| Exposed files    | `/.env` and `/.git/HEAD`. Deep-only: `/.env.local`, `/.env.production`, `/backup.zip`, `/dump.sql`, `/config.json`                                                                                                                                                                                                                                                                                                    |
| Security headers | Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, Referrer-Policy                                                                                                                                                                                                                                                                                                          |
| CORS             | Wildcard origin, and wildcard origin combined with credentials                                                                                                                                                                                                                                                                                                                                                        |
| Health endpoints | Pages that leak internals: `/health`. Deep-only: `/api/health`, `/debug`                                                                                                                                                                                                                                                                                                                                              |
| Backends         | A Supabase or Firebase key found in the page is reported as an info-level note. Deep-only: the anonymous-read probe of the Supabase REST endpoint                                                                                                                                                                                                                                                                     |
| TLS              | TLS version, hybrid post-quantum key exchange (X25519MLKEM768), trust failures (expired, untrusted, hostname mismatch)                                                                                                                                                                                                                                                                                                |
| Certificates     | Expiry, lifetime against the CA/B Forum schedule, key type and size, CA chain (planned Chrome distrust of P-256 CA keys, 2027)                                                                                                                                                                                                                                                                                        |
| AI-readiness     | What AI agents and crawlers can see on the site, scored separately (below)                                                                                                                                                                                                                                                                                                                                            |

The website, API, MCP server, CLI and GitHub Action all run the quick scan. Checks marked deep-only
are not run by the quick scan.

### Score

The score starts at 100 and subtracts a fixed penalty per finding: critical 25, high 15, medium 8,
low 3, info 1. Notes that say "this is fine" cost nothing. A certificate trust failure caps the
score (expired 35, untrusted 40, not yet valid 40, hostname mismatch 45). Each finding carries
evidence and a remediation you can paste into your AI coding tool.

### AI-readiness ("agent exposure") score

A second 0 to 100 score, `report.aiReadiness`, that never changes the security score. It is not an
AI-SEO audit. Seven passive checks (weights in brackets; checks that do not apply are dropped and
the weights renormalized):

| #   | Check                      | Weight | What it looks at                                                                                               |
| --- | -------------------------- | ------ | -------------------------------------------------------------------------------------------------------------- |
| 1   | AI crawler policy          | 15     | robots.txt policy for GPTBot, OAI-SearchBot, ClaudeBot, PerplexityBot, Google-Extended, CCBot                  |
| 2   | `llms.txt`                 | 15     | Present, has a title and links, does not link to private paths or contain token-like strings                   |
| 3   | Content without JavaScript | 20     | Visible text in the home page HTML; empty single-page-app shells                                               |
| 4   | `sitemap.xml`              | 10     | From the `Sitemap:` line in robots.txt, else `/sitemap.xml`                                                    |
| 5   | Structured data            | 15     | JSON-LD, meta description, canonical link, Open Graph tags                                                     |
| 6   | API schema exposure        | 10     | `/openapi.json`; flags admin or internal routes and write operations with no security scheme                   |
| 7   | Agent discovery endpoints  | 15     | `/.well-known/mcp.json`; flags tool manifests that say nothing about authentication (explicit "public" passes) |

Pass is full points, warn half, fail zero. Blocking AI bots is a valid choice and is never a
failure.

**Badge rules.** A scan response includes a signed, stateless badge token (valid 30 days) only when
all of these hold:

- AI-readiness score is 80 or more
- security score is 80 or more
- no critical or high finding
- the scan was of the home page over HTTPS (plain `https://host/`, no cross-host redirect, nothing
  skipped for time)

`GET /badge/{token}.svg` returns the image (an invalid or expired token returns a neutral grey
image); `GET /badge/{token}` is a verification page. The image shows the scanned host (signed into
the token), so a badge cannot pass for another site. Embed it as a link to the verification page:
`<a href="https://shipbadge.com/badge/{token}"><img src="https://shipbadge.com/badge/{token}.svg" alt="Shipbadge agent-ready badge"></a>`.

## Share, export and fix prompts

- **Share link (opt-in).** A result offers "Create share link". Only then is the report stored
  publicly (30 days) and readable at `/r/{id}`: a read-only, `noindex` page with the host, scores,
  findings with fixes and an Open Graph image. `POST /api/share` takes the signed `shareToken` from
  the scan response, never a report body, and the server copies the report from its own cache.
  Without `SHARE_HMAC_KEY` sharing is off and scans are unaffected. The token names the exact scan
  (`meta.scanId`); if a newer scan has replaced the cached report, the answer is 410 and the user
  rescans. A request must be `application/json` from this site (or with no `Origin`). Secret
  findings are stored without location or preview, and query strings are removed.
- **Takedown.** A creator cannot revoke a link. An operator removes one with
  `POST /api/maintenance/share-delete` (body `{"id": "<share id>"}`, bearer `MAINTENANCE_TOKEN`).
- **Export.** "Download Markdown" (report plus fix prompt) and "Download JSON" on a result and on
  `/r/{id}`, generated in the browser.
- **Copy AI fix prompt.** One combined prompt for every security finding and AI-readiness check,
  ordered by severity. Scanned text is flattened, capped and fenced as untrusted data.
- **Sample report.** The made-up sample (`/scan?demo=1`, or "View sample" when the scanner is
  unavailable) has no fix prompt, and its exports are labelled as a sample with fictional findings.

## Architecture

- **Next.js 16** App Router, React 19, MUI, Node 24, on **AWS Amplify Gen 3** compute.
- **Managed Postgres** from the Amplify Gen 3 backend, reached by server code through a
  `service_role` RPC Data API, signed with SigV4 (no password, no connection pool). Tables live in a
  private `scan` schema behind `SECURITY DEFINER` functions; the public key cannot call them.
- No accounts: sign-up is disabled in `amplify.jsonc`.

```text
POST /api/scan {url}
  |
  v
 quota ---------> scan_begin RPC: per-IP, per-network and global daily limits,
  |               report cache lookup (a cache hit spends no scan)
  v
 validate ------> URL parse, SSRF guard, opt-out denylist, DNS resolve
  |
  v
 robots-first --> fetch robots.txt, stop if ShipbadgeBot is disallowed
  |
  v
 pinned fetch --> GET only, connection pinned to the validated IP,
  |               size and time caps, redirects re-validated
  v
 rules ---------> secrets, paths, headers, backends, TLS, AI-readiness
  |
  v
 score ---------> 0-100 score, redacted evidence, fix per finding, badge token
  |
  v
 cache ---------> scan_finish RPC: store report (10 min), release the slot on failure
```

| Path                 | Purpose                                                                                         |
| -------------------- | ----------------------------------------------------------------------------------------------- |
| `app/`               | Pages (`/`, `/scan`, `/bot`, legal pages), `/badge`, and the API routes                         |
| `app/api/`           | `scan`, `capabilities`, `health`, `maintenance` (daily purge and example prewarm, bearer token) |
| `lib/scanner/`       | The engine: SSRF guard, fetcher, robots, TLS probe, redaction, scoring                          |
| `lib/scanner/rules/` | One module per rule family (`secrets`, `paths`, `headers`, `backends`, `tls`, `aiReadiness`)    |
| `lib/server/`        | Env validation, Data API client, quota key hashing, burst limiter, badge tokens                 |
| `migrations/`        | Postgres schema, RPCs and grants, applied by deploy                                             |
| `public/`            | `openapi.json`, `llms.txt`, `llms-full.txt`                                                     |
| `docs/`              | Cost, parity, quota-check and Agent Toolkit notes                                               |
| `tests/`, `e2e/`     | Vitest unit and integration tests; Playwright end-to-end tests                                  |

## Safety model

- **Passive and GET-only.** No exploits, form submissions, logins or credential guessing.
- **robots.txt first.** If the site disallows ShipbadgeBot (or all crawlers) for the scanned page,
  the scan stops. The probes for commonly exposed files (`/.env`, `/.git/HEAD`) do not follow
  per-path rules, because finding them is the point.
- **Opt out** with a full disallow:

  ```text
  User-agent: ShipbadgeBot
  Disallow: /
  ```

- **SSRF guard.** Private, loopback, link-local and cloud-metadata addresses are refused. DNS
  results are validated and pinned for the connection, and redirects to private addresses are
  refused.
- **Redaction.** Reports hold redacted previews of secrets, never full values.
- **Caps.** Size and time limits per fetch and per scan (default whole-scan budget 18 s, hard
  request cap 45 s).
- **Quota and privacy.** 10 free scans per day per IP by default (`SCAN_IP_DAILY_LIMIT`). The IP is stored only as a keyed HMAC hash,
  with the scanned hostname, for 14 days. Home-page reports are normally cached for 10 minutes
  (popular sites: 60 minutes; examples: 26 hours) and stored for up to 2 days. No third-party trackers.
- **Identity.** The scanner sends `ShipbadgeBot/1.0 (+https://shipbadge.com/bot)`. It runs on
  request from a person or agent, except for a scheduled daily refresh of the scanner's example sites.

More: [About ShipbadgeBot](https://shipbadge.com/bot),
[Acceptable Use](https://shipbadge.com/acceptable-use), [SECURITY.md](SECURITY.md).

## API

Free, no key. Full description: [`/openapi.json`](https://shipbadge.com/openapi.json),
[`/llms.txt`](https://shipbadge.com/llms.txt),
[`/llms-full.txt`](https://shipbadge.com/llms-full.txt).

| Endpoint                | Purpose                                                                     |
| ----------------------- | --------------------------------------------------------------------------- |
| `POST /api/scan`        | Body `{"url": "https://..."}`; returns `{success, report, badge?, cached?}` |
| `POST /api/share`       | Body `{"shareToken": "..."}`; returns `{success, id, path, expiresAt}`      |
| `POST /api/mcp`         | Remote MCP server (see "Agents: MCP, CLI and GitHub Action" below)          |
| `GET /api/capabilities` | What is checked, safety properties, link to the spec                        |
| `GET /api/health`       | `{"status":"ok"}`                                                           |

```bash
curl -X POST https://shipbadge.com/api/scan \
  -H "content-type: application/json" \
  -d '{"url":"https://staging.your-app.example"}'
```

Errors are JSON, `{"success": false, "error": "...", "code": "..."}`:

| Status | Code                 | Meaning                                              |
| ------ | -------------------- | ---------------------------------------------------- |
| 400    | `INVALID_URL`        | Not a website address                                |
| 400    | `DNS_NOT_FOUND`      | The domain does not resolve                          |
| 400    | `SSRF_BLOCKED`       | Private or internal address, or robots.txt disallows |
| 403    | `TARGET_DENYLISTED`  | The site opted out of scanning                       |
| 413    | `PAYLOAD_TOO_LARGE`  | Body over 4096 bytes                                 |
| 429    | `RATE_LIMITED`       | Daily limit used up (`Retry-After` to UTC midnight)  |
| 429    | `RATE_LIMITED_BURST` | Too many requests in a few seconds                   |
| 503    | `SCANNER_BUSY`       | Service at capacity; retry after `Retry-After`       |
| 504    | `TARGET_TIMEOUT`     | The scanned site took too long                       |
| 500    | `SCAN_FAILED`        | Unexpected failure                                   |

**Rate limits (defaults):** 10 scans per day per IP (UTC), 100 per day for a whole IPv4 /24 or IPv6 /48,
a burst limit of 6 requests per 10 seconds, and a global daily cap of 300 (by default). A cached report of the
same home page is returned without using a scan. The per-IP limit follows the client address (an IPv4
address or an IPv6 /64, from `CloudFront-Viewer-Address`): one person reaching the site from several
addresses, such as IPv4 and IPv6, gets one allowance per address, bounded by the network limit. See
[docs/QUOTA-CHECKS.md](docs/QUOTA-CHECKS.md).

## Agents: MCP, CLI and GitHub Action

All three use the same passive quick scan as `POST /api/scan`: the same quota (per IP), cache,
robots.txt rule and SSRF guard.

### MCP server

`POST https://shipbadge.com/api/mcp` is a remote MCP server (Streamable HTTP, JSON-RPC 2.0,
stateless, no sessions, plain JSON responses). No authentication; rate limited per IP address, with
a burst limiter and an 8 KB body cap. Revisions 2026-07-28 (`server/discover`) and 2025-11-25 and earlier (`initialize`) are both served; JSON-RPC batches are refused. A foreign `Origin` gets 403 and a non-JSON `Content-Type` 415 (`/api/scan` too); clients with no `Origin` are unaffected. It is advertised in
[`/.well-known/mcp.json`](https://shipbadge.com/.well-known/mcp.json), by an MCP Server Card at `/api/mcp/server-card` and by `/.well-known/ai-catalog.json`. The handler is hand-written
(`lib/server/mcp.ts`, about 400 lines, no new runtime dependency) so that it can reuse the scan
route as is; the 1.x `@modelcontextprotocol/sdk` client and the 2.x `@modelcontextprotocol/client` (auto and pinned to 2026-07-28) are used in `tests/mcp.interop.test.ts`
to prove it speaks the protocol.

Private and local addresses are refused. Sent with a scheme, such as `http://localhost:3000` or
`http://10.0.0.1`, they are stopped by the firewall with an HTML HTTP 403 before they reach the MCP
server, so that answer is not JSON-RPC. A bare `localhost` gets a normal tool error.

Tools: `scan_site` `{url}` (text summary plus the full report as `structuredContent`; a rate limit or
blocked target is a tool error) and `explain_check` `{check}` (a methodology entry, no request to any
site).

```bash
# Claude Code
claude mcp add --transport http shipbadge https://shipbadge.com/api/mcp
```

```jsonc
// Cursor: .cursor/mcp.json
{ "mcpServers": { "shipbadge": { "url": "https://shipbadge.com/api/mcp" } } }
```

```jsonc
// VS Code: .mcp.json in the workspace
{ "mcpServers": { "shipbadge": { "type": "http", "url": "https://shipbadge.com/api/mcp" } } }
```

### CLI

Zero dependencies, Node 18 or newer.

```bash
npx shipbadge https://staging.your-app.example --fail-on high
```

Or install it with `npm install -g shipbadge`. From a clone, `node bin/shipbadge.mjs` runs the same CLI.

Options: `--json`, `--fail-on critical|high|medium|low|none` (default `high`), `--api <url>`,
`--allow-stale`.
Exit codes: `0` success, `1` finding at or above `--fail-on`, `2` usage, network or other API error,
`3` rate or site limit (429), scanner busy (503) or stale result without `--allow-stale`,
`4` unexpected internal error.

When a site reaches its daily limit, the API may return a stored report marked `stale`. The CLI
shows its age and skips it unless you pass `--allow-stale` to evaluate it.
The npm package [`shipbadge`](https://www.npmjs.com/package/shipbadge) is built from
[`packages/cli`](packages/cli).

### GitHub Action

Published as `v1` (see the [releases](https://github.com/shipbadge/shipbadge/releases) and
[changelog](CHANGELOG.md)):

```yaml
- uses: shipbadge/shipbadge@v1
  with:
    url: https://staging.your-app.example
    fail-on: high # critical, high, medium, low or none
```

Inputs: `url` (required), `fail-on` (default `high`), `allow-stale` (default `false`: a stale stored
result of a site that reached its daily scan limit is skipped with a warning), `api` (default
`https://shipbadge.com`).
Outputs: `score` (security) and `ai-score` (AI readiness, when available), both 0-100.
On CLI exit 3 the Action warns and skips without failing the job or setting score outputs.
Other exit codes pass through. Evaluated reports get a job summary with scores, findings and the
age of any cached result. GitHub-hosted runners share IP addresses, so a rate limit may reflect
other jobs. `.github/workflows/action-selftest.yml` tests the action against a
mock API (`scripts/mock-scan-server.mjs`), never a live scan.

## Run locally

Prerequisites:

- Node 24 (`.nvmrc`)
- AWS CLI with the `aws amplifygen3` command group
- Docker or Finch, only if you want the local Gen 3 backend stack (`aws amplifygen3 local run`)

```bash
npm ci
[ -f .env.local ] || touch .env.local   # then add the variables below
npm run dev                             # http://localhost:3000
```

The UI, the scanner engine and the tests run without a backend. A real `POST /api/scan` needs the
database for quota, so it needs `AMPLIFY_BACKEND_URL` (your preview backend, or the local stack from
`aws amplifygen3 local init` / `local run`, which needs Docker or Finch) and AWS credentials the
SDK can find.

### Environment variables

Names and defaults only; set secrets with `aws amplifygen3 var set NAME --secret`.

| Variable                                          | Required  | Default          | Description                                                                                                                                                                                                                                |
| ------------------------------------------------- | --------- | ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `QUOTA_HMAC_KEY`                                  | yes       |                  | Secret, 48+ characters; keys the HMAC of the client IP                                                                                                                                                                                     |
| `AMPLIFY_BACKEND_URL`                             | for scans |                  | Backend URL of the Data API                                                                                                                                                                                                                |
| `MAINTENANCE_TOKEN`                               | no        |                  | Secret, 48+ characters; bearer token for `POST /api/maintenance`. Unset closes that endpoint only                                                                                                                                          |
| `BADGE_HMAC_KEY`                                  | no        |                  | Secret; signs badge tokens. Unset means no badges                                                                                                                                                                                          |
| `SHARE_HMAC_KEY`                                  | no        |                  | Secret, 48+ characters; signs share tokens. Unset means no share links                                                                                                                                                                     |
| `SHARE_DAILY_LIMIT`                               | no        | `10`             | Share links one client may create per UTC day (`SHARE_DAILY_LIMIT_WIDE` 30 per network, `SHARE_GLOBAL_DAILY_CAP` 300 in total)                                                                                                             |
| `SITE_INDEXABLE`                                  | no        | `false`          | `true` at build time lets search engines index the site                                                                                                                                                                                    |
| `SCANNER_DENYLIST`                                | no        |                  | Comma-separated hostnames or suffixes the scanner refuses                                                                                                                                                                                  |
| `SCAN_DEADLINE_MS`                                | no        | `18000`          | Whole-scan time budget                                                                                                                                                                                                                     |
| `SCAN_HARD_TIMEOUT_MS`                            | no        | `45000`          | Hard cap per request (must exceed `SCAN_DEADLINE_MS`)                                                                                                                                                                                      |
| `SCAN_IP_DAILY_LIMIT`                             | no        | `10`             | Scans per IP per day (`SCAN_DAILY_LIMIT` is the older name and still works when this is empty). The hero, scanner and final call-to-action copy follow it live (`/api/capabilities`); the FAQ, API docs and `llms` files state the default |
| `SCAN_DAILY_REQUEST_CEILING`                      | no        | `60`             | Requests per IP per day, refused ones included                                                                                                                                                                                             |
| `SCAN_DAILY_LIMIT_WIDE`                           | no        | `100`            | Scans per day for a whole /24 (IPv4) or /48 (IPv6)                                                                                                                                                                                         |
| `SCAN_GLOBAL_DAILY_CAP`                           | no        | `300`            | Live scans per UTC day for the whole service (1 to 100000)                                                                                                                                                                                 |
| `SCAN_TARGET_DAILY_CAP`                           | no        | `20`             | Live (non-cached) scans of one target host per UTC day (1 to 100000); the five example sites are exempt                                                                                                                                    |
| `SCAN_CACHE_TTL_SEC`                              | no        | `600`            | How long a report is served again without spending a scan (the example sites keep 26 hours)                                                                                                                                                |
| `SCAN_BURST_MAX` / `SCAN_BURST_WINDOW_SEC`        | no        | `6` / `10`       | Per-instance burst limiter                                                                                                                                                                                                                 |
| `SCAN_MAX_INFLIGHT`                               | no        | `8`              | Concurrent scans per server instance                                                                                                                                                                                                       |
| `DB_FIRST_CALL_TIMEOUT_MS` / `DB_CALL_TIMEOUT_MS` | no        | `10000` / `5000` | Database call limits (the first call may wake the database)                                                                                                                                                                                |

The three capacity settings (`SCAN_IP_DAILY_LIMIT`, `SCAN_GLOBAL_DAILY_CAP`, `SCAN_TARGET_DAILY_CAP`) are
read on every request and are forgiving: an empty value, text, zero, a negative or fractional number, or
a number above 100000 is ignored and the default is used, so a typo can never stop scanning. They are
sent to the database as bounded parameters (no migration is needed to change them).

#### Per-target cap and busy days

- **Per-target cap.** At most `SCAN_TARGET_DAILY_CAP` live scans of the same host per UTC day (cache
  hits do not count; only the cacheable pre-warmed example pages are exempt; `host:http` is its own
  target; a trailing dot and capitals name the same host). The counter is one atomic SQL statement
  (`scan.target_day`, keyed by the plain normalized host: hostnames are not personal data), so
  concurrent requests cannot exceed it. When a target is capped, its latest stored report (inside the
  2-day retention) is served with `cached: true`, `stale: true` and `cachedAt` (no badge is issued
  for it), and the UI says so; with no stored report the answer is 429 `TARGET_LIMIT` with
  `Retry-After` set to the seconds until UTC midnight. Either way the requester's own per-IP quota is
  not spent, and a requester already at their own limit still gets the free stale report.
- **No owner lockout.** One network (the /24 or /48 behind `wide_key`) can make at most 3 live scans
  of one target per UTC day, so a few clients cannot use up a target's cap alone. A capped target also
  lets one live scan through per hour (a "trickle", claimed atomically on `scan.target_day.last_trickle_at`)
  once its newest stored report is older than 60 minutes, so the owner can always get a fresh result.
- **Popular targets.** A target live-scanned by at least 3 different networks in the last hour keeps
  its cached report for 60 minutes instead of `SCAN_CACHE_TTL_SEC`. One client scanning several paths
  never makes a target popular.
- **Lock order.** `scan_begin`, `scan_finish`, refunds and maintenance take row locks in one order
  (quota, then target, then global), with `lock_timeout` 5 s, so they cannot deadlock.
- **Busy responses.** 503 `SCANNER_BUSY` carries a `reason`: `busy` (many scans running or no client
  address), `unavailable` (database) or `daily_capacity` (the service's daily live-scan cap).
- **Busy screen.** For 429 and 503 the scan page explains why and says when to retry (from
  `Retry-After`). Only `TARGET_LIMIT` and `SCANNER_BUSY` offer the example sites (they can still be
  answered from the cache); `RATE_LIMITED` and `RATE_LIMITED_BURST` are refused before the cache.

#### Team tier interest counter

The landing page asks once whether a team tier would be useful ("Yes, I'd use it" or "Not for us").
`POST /api/interest` (JSON only, same origin; body `{}`, `{"choice":"team"}` or `{"choice":"no"}`)
answers 204 and adds one to a daily total (`scan.interest_day`: a day, a yes count and a no count,
nothing else). One answer per client per day is counted, by a flag on the client's existing
pseudonymous rate-limit record (a keyed hash of the network address), and at most 2 per network
(/24 or /48), so rotating IPv6 /64s does not inflate it; there is also a service-wide cap of 5000 a
day. Those records are deleted with the rate-limit counters after the previous UTC day. No IP address,
user agent or referrer is stored. Read the counts with `GET /api/maintenance/interest` and the
`MAINTENANCE_TOKEN` bearer token: the last 60 days, newest first, as `{day, yes, no}`.

#### Raising the limits for a judging window

The defaults do not change. The owner can raise them on production with environment variables and a
redeploy, no code change: `aws amplifygen3 var set SCAN_IP_DAILY_LIMIT 20 -e production` (and, if one
office or school shares a network, `SCAN_DAILY_LIMIT_WIDE`, `SCAN_DAILY_REQUEST_CEILING` and
`SCAN_GLOBAL_DAILY_CAP`), then `var unset` afterwards. The wide limit must stay at or above the
per-IP limit to have any effect. The hero, scanner and closing call-to-action read the live per-IP limit from `/api/capabilities`
(cached for 5 minutes at the edge), so their "free scans a day" text follows it. The FAQ, the API
docs, `openapi.json` and the `llms` files are static and state the default of 10.

#### Example sites are pre-scanned

The five example chips on the scanner (`shipbadge.com`, `expired.badssl.com`,
`self-signed.badssl.com`, `http.badssl.com`, `example.com`) are scanned fresh by the daily `POST /api/maintenance` run and
stored in the report cache for 26 hours (allowlist and lifetime in `lib/exampleTargets.ts`), so a
click is a free cache hit. The run uses its own synthetic quota identity, so no visitor's scans are
spent; it counts toward `SCAN_GLOBAL_DAILY_CAP` (5 scans a day, and at most 15 a day for the prewarm identity) and it uses the same engine, robots
rules and SSRF guards as any scan.

### Scripts

| Command                                       | What it runs                     |
| --------------------------------------------- | -------------------------------- |
| `npm run dev`                                 | Next.js dev server               |
| `npm test`                                    | Vitest                           |
| `npm run test:e2e`                            | Playwright (desktop and mobile)  |
| `npm run build`                               | Production build                 |
| `npm run lint` / `typecheck` / `format:check` | ESLint, `tsc --noEmit`, Prettier |

## Deploy your own

Deploys are prebuilt: build the adapter output locally (or in CI), then upload it.

```bash
npx @aws-amplifygen3/adapter-nextjs
aws amplifygen3 deploy --prebuilt
```

Why prebuilt: the build then runs on your machine instead of the service, which saves free-plan
build compute (measured 1.2 s service-side "Built" step prebuilt vs 21 s for a source build on the
skeleton app; the gap grows with app size; see [`docs/COST.md`](docs/COST.md)). `deploy` settings
are in [`amplify.jsonc`](amplify.jsonc); no git auto-build is connected. Build the prebuilt on
Linux x64 if you add native dependencies.

1. **Create the app:** `aws amplifygen3 create --name <your-app>`.
2. **Set secrets** before the first deploy (values go on stdin, never in the repo; they take effect
   on the next deployment):

   ```bash
   openssl rand -base64 48 | aws amplifygen3 var set QUOTA_HMAC_KEY --secret -e preview
   openssl rand -base64 48 | aws amplifygen3 var set MAINTENANCE_TOKEN --secret -e preview
   openssl rand -base64 48 | aws amplifygen3 var set BADGE_HMAC_KEY --secret -e preview
   ```

3. **Migrations:** schema changes are new files in `migrations/`; never edit an applied one. A
   prebuilt deploy carries `migrations/` and applies the new ones ("1 migration applied").
4. **Daily purge:** `.github/workflows/keepalive.yml` calls `POST /api/maintenance` once a day, which
   purges old rows and keeps the backend from pausing after 7 idle days. It needs the repository
   secrets `KEEPALIVE_URL` and `MAINTENANCE_TOKEN`.

## Built with the AWS Agent Toolkit

All Amplify Gen 3 work was driven by the `aws-amplify` skill from the AWS Agent Toolkit (install
proof, and a step-by-step table of the skill guidance and CLI commands per milestone, in
[`docs/AGENT-TOOLKIT.md`](docs/AGENT-TOOLKIT.md)). The skill drove:

- checking credentials and name collisions before the first deploy
- `local init`, `amplify.jsonc` and invite-only sign-in config
- prebuilt deploys and reading usage and allowance figures
- migrations: a private schema, `SECURITY DEFINER` functions with a pinned `search_path`, and RLS
- `service_role` access with the SDK credential chain instead of a secret key
- secrets with `var set --secret`, and the attacker-view checks against the Data API
- security headers through Next.js `headers()`, because `amplify.jsonc` has no headers setting

Commits that used the skill are tagged `[amplify-skill]` in their subject line; list them with
`git log --oneline --grep='\[amplify-skill\]'`. [`AGENTS.md`](AGENTS.md) tells coding agents to load
the skill for all Amplify work.

## Running cost

Measured on the `preview` environment (us-east-1, Basic plan), one machine, sequential scans; full
tables and caveats in [`docs/COST.md`](docs/COST.md).

| Measure                                      | Value                                                                           |
| -------------------------------------------- | ------------------------------------------------------------------------------- |
| CPU per scan (`process.cpuUsage`), p50 / p90 | 52 ms / 93 ms (mean 63 ms, cold first request 290 ms)                           |
| Scan latency, p50 / p95                      | 513 ms / 4.2 s (slowest sites are badssl TLS failures)                          |
| Scans per month inside 14,400 vCPU-seconds   | about 277,000 at p50; about 155,000 at p90; about 49,600 at the cold worst case |
| At the default 300 per day global cap        | about 840 vCPU-seconds a month, under 6% of the allowance                       |
| Prebuilt vs source build ("Built" step)      | 1.2 s vs 21 s                                                                   |
| Prebuilt deploy of the scanner               | 18 to 34 s service-side                                                         |
| Database wake after about 10 idle minutes    | 3.2 s once, then 157 to 281 ms warm                                             |
| Backend BCU-hours this month                 | 0.26 after the M1 to M3 work (the service lags use by about an hour)            |

Caveats: `process.cpuUsage()` counts Node's work, not what the platform bills as compute duration;
the billed figure, build minutes, requests and transfer are console-only. The backend pauses when
its monthly BCU-hours run out, so check usage daily (see the ops note in `docs/COST.md`).

## Testing

| Suite                | Tool                                                 | Command            |
| -------------------- | ---------------------------------------------------- | ------------------ |
| Unit and integration | Vitest (the SQL runs on in-process Postgres, PGlite) | `npm test`         |
| End to end           | Playwright, desktop and mobile                       | `npm run test:e2e` |

The current test counts are in the CI run logs.

CI (`.github/workflows/ci.yml`) runs four jobs on every push and pull request (pull requests from
forks skip `author-check`):

- **check:** lint, Prettier, typecheck, Vitest, build, Playwright
- **author-check:** every commit author, committer and trailer identity must be on the allowlist; the
  only exception is the author of a merge commit GitHub itself creates (two or more parents,
  committer GitHub), which may be the maintainer account by exact name and noreply address
- **gitleaks:** full-history secret scan
- **denylist:** grep over tracked files for patterns that must never be committed

[`docs/PARITY.md`](docs/PARITY.md) compares scores with the prototype scanner on the same sites;
[`docs/QUOTA-CHECKS.md`](docs/QUOTA-CHECKS.md) records live quota and permission checks.

## Roadmap

Planned directions, not commitments. Order and scope may change.

- An optional deep-scan mode in the public API and the MCP `scan_site` tool
- A docs page for every check: what it looks for, its severity, whether it runs in the quick scan
  or only the deep scan, and how to fix it
- The GitHub Action posting (or updating) a pull request comment with the results
- Opt-in scan history for verified site owners
- An anonymous public stats page with daily counts only, and no hostnames

Ideas and pull requests are welcome: open an [issue](https://github.com/shipbadge/shipbadge/issues)
to discuss a direction, or see [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Provenance

The scanning rules were ported from an earlier private prototype that never launched. The codebase,
runtime and AI-readiness feature are new, built from December 9 for this project.

## Contributing and security

To contribute, see [`CONTRIBUTING.md`](CONTRIBUTING.md): dev setup, the checks to run before a pull
request, and how review works. Repo rules for coding agents are in [`AGENTS.md`](AGENTS.md).

For public questions and bug reports, use the
[issue tracker](https://github.com/shipbadge/shipbadge/issues).
For abuse reports, opt-out requests or shared report takedowns, email shipbadge.dev@gmail.com.
Site owners can also [opt out via robots.txt](https://shipbadge.com/bot).

Report vulnerabilities privately, as described in [`SECURITY.md`](SECURITY.md): through
[GitHub private vulnerability reporting](https://github.com/shipbadge/shipbadge/security/advisories/new)
or by email to shipbadge.dev@gmail.com. Never report a vulnerability in a public issue.

## License

Apache-2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
