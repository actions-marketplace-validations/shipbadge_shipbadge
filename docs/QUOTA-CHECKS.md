# Quota checks on the preview (M3)

Live checks of the Postgres quota against the `shipbadge` preview environment, 2026-12-09. The
preview URL, the backend URL and every secret are written as placeholders. Each check also has an
automated test (named in the last column); the SQL itself runs in `tests/migration.sql.test.ts`
on an in-process Postgres (PGlite) with the real migration file.

Settings on the preview: `QUOTA_HMAC_KEY` and `MAINTENANCE_TOKEN` (secrets). Everything else uses the
defaults (3 scans per key per day, 30 requests, global cap 300, cache TTL 600 s).

| #   | Check                                                                                               | Live result                                                                                                                                                                                                            | Automated test                            |
| --- | --------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------- |
| 1   | 4th scan from one client is refused                                                                 | scans 1 to 3 (example.com, github.com, mozilla.org) answered 200; the 4th (wikipedia.org) answered **429 `RATE_LIMITED`**, "Free scan limit reached. Try again tomorrow.", `Retry-After` to UTC midnight (64729 s)     | `scan-route-db`, `migration.sql`          |
| 2   | Forged `X-Forwarded-For`, `True-Client-IP` and `CloudFront-Viewer-Address` do not change the bucket | scans 2 and 3 were sent with different forged values each time; the 4th, with yet other forged values, still got **429**                                                                                               | `scan-route-db`, `quotaKey`, `clientIp`   |
| 3   | Burst limit has its own code and message                                                            | 7 quick requests from one client: the 7th answered **429 `RATE_LIMITED_BURST`**, "Too many requests. Wait a few seconds and try again.", `Retry-After: 10`                                                             | `review-m3`                               |
| 4   | A cache hit spends no quota and is labelled                                                         | `example.com` scanned (fresh, no `cached` field), then again with a different `#fragment`: **200, `cached: true`, `cachedAt` ISO 8601**, in 137 ms; the key's quota afterwards still allowed two more scans            | `review-m3`, `scan-route-db`, `db-client` |
| 5   | A fragment cannot poison the cache                                                                  | `https://example.com/#frag-one` was scanned, and `https://example.com/#other` was served from the cache: both reports name `meta.targetUrl` = `https://example.com/`                                                   | `review-m3`                               |
| 6   | Refusal cache                                                                                       | after the 4th scan, requests 5 to 7 (another site, forged headers, a third site) were refused with 429 without a database call (proved by the unit test; the live run shows 100 to 160 ms answers)                     | `review-m3`                               |
| 7   | Global cap                                                                                          | with `SCAN_GLOBAL_DAILY_CAP=1` on the preview (deployed, then removed and redeployed): two scans of uncached sites both answered **503 `SCANNER_BUSY`** with `Retry-After` (64878 s)                                   | `scan-route-db`, `migration.sql`          |
| 8   | Sign-up is refused                                                                                  | `POST <backend-url>/auth/sign-up/email` with the publishable key: **400 `EMAIL_PASSWORD_SIGN_UP_DISABLED`**. No account was created                                                                                    | none (live only)                          |
| 9   | `anon` cannot call the RPCs                                                                         | `POST <backend-url>/rest/rpc/scan_begin` (new 9-argument signature), `scan_finish`, `scan_maintenance`: **401, 42501 permission denied for function** each. The helper `scan.release_slots` is not served (`PGRST202`) | `migration.sql`                           |
| 10  | `anon` cannot read the tables                                                                       | all four tables with `Accept-Profile: scan`: **406 PGRST106** ("Only the following schemas are exposed: public"); without it they are not in `public` (404 PGRST205)                                                   | `migration.sql`                           |
| 11  | Maintenance endpoint                                                                                | no header 401; wrong token 401; correct bearer token **200** with `Cache-Control: no-store` and `{"success":true,"purged":{"abandoned":0,"quota_day":0,"global_day":0,"scan_cache":0,"scan_request":0}}`               | `maintenance`                             |

Settings on the preview: `QUOTA_HMAC_KEY` and `MAINTENANCE_TOKEN` (secrets, 64 characters,
rotated for this run). Everything else uses the defaults (3 scans per client per day, 30 per
network /24 or /48, 30 requests, global cap 300, cache TTL 600 s).

A refused client no longer gets cache hits: once the database has said "daily limit" or "request
ceiling" for a key, that key is answered 429 from memory until the day rolls over (the earlier
version of this document showed cache hits for an exhausted client; that behaviour is gone on
purpose, so a refused client cannot keep the database awake).

## Dec 12 review: a 4th live scan at a limit of 3

A pre-launch review on the live site got 4 live scans from what it saw as one client while the limit
was 3. What was checked in the code (Dec 13):

- The counting is right. `tests/scan-limit-sql.test.ts` runs the real scan route, the real Data API
  wrapper and the real migrations (PGlite): one client address gets exactly the limit (10 now), then
  429 `RATE_LIMITED`; a cached home page and the pre-warmed examples stay free after it, and MCP
  spends the same allowance. Forged `X-Forwarded-For`, `True-Client-IP` and port changes do not
  matter.
- The limit is keyed on the client address and nothing else (there are no cookies). A visitor whose
  requests arrive from more than one address gets one allowance per address: IPv4 and IPv6 from one
  machine, an egress that rotates addresses (cloud sandboxes, corporate NAT pools, VPNs, privacy
  relays), or a proxy or CDN in front of the custom domain, which makes CloudFront see the proxy's
  address. Only the per-network limit (100 per /24 or /48) bounds that. The same test file
  reproduces the IPv4/IPv6 and rotating-egress cases.
- Fixed: a private or reserved address is no longer accepted as the client, neither from
  `CloudFront-Viewer-Address` nor from the X-Forwarded-For fallback. Before, a proxy chain one hop
  longer than the measured one put an internal hop at the 4th-from-end slot, and its address changed
  per request, so every request got a fresh allowance. Such a request is now refused as "no client
  address" (503), never put into a per-hop bucket.
- New in the `scan_request` log line: `addr` (`viewer`, `xff` or `none`: which header gave the client
  address) and `xffHops` (how many X-Forwarded-For entries the request had). Never the address.

Confirm which case hit the review (read-only):

```bash
# Which header keyed each scan, and the proxy chain length
aws amplifygen3 logs get -e production --since 24h --filter scan_request
# The address CloudFront saw per request (compare the review's requests)
aws amplifygen3 logs get --log-type access -e production --since 24h \
  --filter '{ $.path = "/api/scan" }'
# A limit override left in the environment (SCAN_IP_DAILY_LIMIT, or the older SCAN_DAILY_LIMIT)
aws amplifygen3 var list --all -e production
```

Then repeat check 1 from one machine with `curl -4` only, and again with `curl -6` only.

## What could not be checked live, and why

- **`authenticated` role against the RPCs and tables.** Sign-up is disabled, so there is no user to
  sign in as, and creating one with the admin API would write a test account into the preview backend.
  The refusal is proven on the real migration in `migration.sql.test.ts` (`set role authenticated`:
  permission denied on all three functions and all four tables), where `authenticated` and `anon`
  have the same grants (none).
- **Reading `scan.scan_request` on the deployed database ("hostname only").** `aws amplifygen3 db token`
  is refused for the `amplify-ops` profile
  (`AccessDeniedException ... CreateOAuth2TokenWithIAM ... Unauthorized`), and this machine has no
  Docker or `psql`, so the deployed tables cannot be read. The checks instead are: the table's
  `host` column has a check constraint that rejects `/ ? # @` and whitespace (proved in
  `migration.sql.test.ts`: a URL as host raises an error), and a route test asserts the database only
  receives the HMAC key and the hostname (`scan-route-db`: "the database sees only the HMAC key and
  the hostname").
- **IPv6 viewer addresses on the live preview.** This machine has no IPv6 route (`curl -6` is
  answered through an IPv4 path: the address echo service reported an IPv4 address), so the
  unbracketed `CloudFront-Viewer-Address` format could not be exercised end to end. The parser is
  tested with the documented format (`2001:db8:85a3::8a2e:370:7334:60776`, `2001:db8::a:b:c:d:4443`
  and full eight-group addresses) in `clientIp.test.ts` and `review-m3.test.ts`; a request whose
  address cannot be parsed is refused with 503 (never put into a shared bucket), so a wrong guess
  fails visibly. Verify with a real IPv6 client.
- **A purge of old rows on the live database.** There are no rows older than yesterday yet, so the
  live call returns zero counts. The purge itself is proven in `migration.sql.test.ts`
  ("scan_maintenance purges old rows only", with rows aged 3 days, 9 days, 15 days and so on).
  Re-run the maintenance call after 2 days of traffic to see non-zero counts.

## Repeating the checks

```bash
# 4th scan, then a forged retry (use four different sites; no more than 6 requests in 10 s)
for s in example.com github.com mozilla.org wikipedia.org; do
  curl -s -o /dev/null -w "$s %{http_code}\n" -X POST "<preview-url>/api/scan" \
    -H 'content-type: application/json' -d "{\"url\":\"$s\"}"; sleep 2; done

# maintenance (token from the repository secret, never printed)
curl -s -X POST -H "Authorization: Bearer $MAINTENANCE_TOKEN" "<preview-url>/api/maintenance"

# attacker view of the backend (publishable key only)
curl -s -X POST "<backend-url>/rest/rpc/scan_maintenance" -H "apikey: $PUBLISHABLE_KEY" \
  -H 'content-type: application/json' -d '{}'
curl -s -X POST "<backend-url>/auth/sign-up/email" -H "apikey: $PUBLISHABLE_KEY" \
  -H "origin: <preview-url>" -H 'content-type: application/json' \
  -d '{"email":"nobody@example.invalid","password":"Probe-Password-12345","name":"probe"}'
```
