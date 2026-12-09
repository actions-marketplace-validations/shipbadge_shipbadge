# M5: AI-readiness ("agent exposure") score and badge

Design notes. The code is in `lib/scanner/rules/aiReadiness.ts`, `lib/server/badge.ts`,
`lib/badge/svg.ts` and `app/badge/[token]/route.ts`.

## The seven checks and the GET budget

Quick mode sends **4 extra GETs** (`AI_QUICK_MAX_PROBES`), in parallel, inside the 18 s scan
deadline, through the same `budgetedFetch` -> pinned `safeFetch` as every other probe (SSRF guard,
DNS pinning, DeploylensBot user agent, byte and time limits). robots.txt is decided first, so a
site that disallows DeploylensBot is refused before any of them. The robots.txt text and the home
page HTML are reused from what the engine already fetched (no refetch).

| Check                 | Quick-mode request                                                     | Deep mode adds                               |
| --------------------- | ---------------------------------------------------------------------- | -------------------------------------------- |
| 1 AI crawler policy   | none (robots.txt reused)                                               |                                              |
| 2 llms.txt            | `GET /llms.txt`                                                        | `/llms-full.txt`                             |
| 3 Content without JS  | none (home page reused)                                                |                                              |
| 4 sitemap.xml         | `Sitemap:` URL from robots.txt (same host), else `/sitemap.xml`, 64 KB |                                              |
| 5 Structured data     | none (home page reused)                                                |                                              |
| 6 API schema exposure | `GET /openapi.json` (the most common path)                             | `/swagger.json`, `/v3/api-docs`              |
| 7 Agent discovery     | `GET /.well-known/mcp.json` (the most common manifest)                 | `/.well-known/ai-plugin.json`, `/agent.json` |

Why these four: they are the cheapest set that exercises every check that needs a request, and
`/openapi.json` and `/.well-known/mcp.json` are the likeliest hit for the API and agent checks.
`/api-docs` and `/swagger-ui/` from the spec are left out (HTML UIs, not schemas). Payment-protocol discovery paths are
out: this product has no payments. Deep mode is not exposed in the UI.

## Decisions the spec left open

- **Check 1 pass:** all four major bots (GPTBot, ClaudeBot, PerplexityBot, Google-Extended) have a
  group of their own in robots.txt, or `*` disallows `/` (an explicit "no AI" policy). Anything
  else is a warn. It never fails. A bot without its own group inherits a blocking `*` group
  (reported `blocked`), otherwise it is `unspecified`.
- **Check 3:** pass at 200 or more words, or 50 or more words without an empty app root
  (`#root`, `#app`, `#__next`, `#__nuxt`, `#___gatsby`); warn otherwise.
- **Check 6 statuses:** a public schema is `pass` (it is "info" in the spec). It is `warn` plus a
  medium finding for admin or internal routes (path or `admin`/`internal` tag or `x-internal`) or
  for write operations with no effective security. An explicit top-level or operation-level
  `security: []` means public on purpose, so the writes are not flagged. A public schema with no
  problem produces no finding (an info finding would cost score points for nothing).
- **Check 7 statuses:** `pass` for a valid manifest, `warn` for invalid JSON or JSON that does not
  look like a manifest, `warn` plus a **medium** finding when a manifest lists `tools` and declares
  no auth (`auth.type: "none"` counts as none; `auth`, `authentication`, `authorization`,
  `authorization_servers`, `oauth`, `oauth2`, `requiresAuth`, `auth_required`, `security` and
  `securitySchemes` count as declared). It is medium, not high, because we do not verify that the
  endpoint really serves the tools. The spec's extra condition (the endpoint answers a
  GET with a tool list) would need one more request per manifest and is not checked.
- **n/a:** checks 6 and 7 are n/a when nothing is found; any check whose probe was skipped because
  the scan time budget was spent is n/a too. n/a checks are left out of the score and the weights
  renormalized.
- **The AI score never feeds the security score.** Only the three kinds of security finding above
  join `findings[]` (and therefore the security score), exactly like any other finding.

## Badge

Token: `b64url(JSON{h,s,a,exp}).b64url(HMAC-SHA256(BADGE_HMAC_KEY, payload)[0..16])`. Issued by the
scan route only when `badgeBlockers()` (`lib/badge/eligibility.ts`) is empty: both scores at least 80;
**no critical or high finding** whatever the scores; the scan was of a plain `https://host/` home page
(no port, path or query) that did not redirect to another host; nothing skipped for time (no
"responded slowly" disclaimer, no AI check skipped; a genuine n/a such as "no manifest exists" is
fine). It also needs `BADGE_HMAC_KEY` (at least 48
characters) is set; it is read lazily, so a missing key only turns badges off. Nothing is stored:
no migration, no database read per view.

`GET /badge/<token>.svg` and `GET /badge/<token>` share one route handler, because a folder cannot
be named `[token].svg`. Invalid or expired tokens get a neutral grey SVG (200, 5 minute cache), and
the page says the badge is not valid. A valid SVG is cached for one hour.

Anyone can scan any public site, so a badge states that a scan of that host scored 80 or above on
both scores on the day it was issued; the verification page says so and carries the expiry.

## Hardening and rules added in review

- **Linear parsing.** The AI rule reads at most 256 KB of the home page (`AI_HTML_CAP`). Visible text
  is one `indexOf` pass; comments are stripped with an `indexOf` loop before the empty-root test
  (bounded, non-nested pattern over the first 200 KB); `<meta>`, `<link>` and JSON-LD `<script>`
  blocks are located with `indexOf`, tags over 2 KB are skipped and attribute regexes are bounded.
  The llms.txt link regexes are bounded the same way. Timing tests cover hostile pages.
- **llms.txt private paths** count only on the **scanned site's own origin** and only at the root:
  `/admin`, `/administrator`, `/internal`, `/private`, `/dashboard`, `/console`, `/backoffice`,
  `/debug`, `/backup(s)`, `/secret(s)`, `/phpmyadmin`, `/.env*`, `/.git`, `/api/internal`. Links to
  other hosts (`github.com/acme/sdk/tree/main/internal/`, `vercel.com/dashboard`) and nested docs
  paths (`/docs/api/admin/`) do not count.
- **Secrets in llms.txt** are also reported with the finding `secrets.ts` produces, at its own
  severity (critical or high for a live key), next to the medium "points agents at private areas"
  finding. Evidence is redacted.
- **`meta.probesFetched`** is the number of extra AI-readiness GETs. It is separate from
  `meta.pagesFetched`, which keeps its meaning (the page, scripts, maps and exposed-file probes).
- **Badge token** is refused at mint time if longer than 600 characters (the verify limit; a
  253-character host fits), and the signature must be in canonical base64url, so a badge has exactly
  one URL.
- **The site-wide CSP from `next.config.ts` also applies to `/badge/*`**; it is harmless for the SVG
  (no scripts, no links) and was not scoped away.

## Follow-ups (not done)

- A `Sitemap:` URL on another host is ignored (same host only); `.xml.gz` sitemaps are not read.
- The "endpoint really serves the tools" condition for check 7.

## E2E keys

`playwright.config.ts` generates `E2E_BADGE_KEY` per run (never written to a file) and gives it to
the test server as `BADGE_HMAC_KEY` and to the tests through the environment. When it was generated
in this run, an already running server on the port is not reused (it would have another key). For
`E2E_BASE_URL` runs against a server you started yourself, start that server with
`BADGE_HMAC_KEY=<key>` and export the same value as `E2E_BADGE_KEY`.
