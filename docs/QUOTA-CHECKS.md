# Quota checks on the preview (M3)

Live checks of the Postgres quota against the `deploylens` preview environment, 2026-12-09. The
preview URL, the backend URL and every secret are written as placeholders. Each check also has an
automated test (named in the last column); the SQL itself runs in `tests/migration.sql.test.ts`
on an in-process Postgres (PGlite) with the real migration file.

Settings on the preview: `QUOTA_HMAC_KEY` and `MAINTENANCE_TOKEN` (secrets). Everything else uses the
defaults (3 scans per key per day, 30 requests, global cap 300, cache TTL 3600 s).

| #   | Check                                                                                               | Live result                                                                                                                                                                                                                                      | Automated test                          |
| --- | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------- |
| 1   | 4th scan from one client is refused                                                                 | scans 1 to 3 (example.com, github.com, mozilla.org) answered 200; the 4th (wikipedia.org) answered **429 RATE_LIMITED**, `Retry-After` to UTC midnight (66378 s)                                                                                 | `scan-route-db`, `migration.sql`        |
| 2   | Forged `X-Forwarded-For`, `True-Client-IP` and `CloudFront-Viewer-Address` do not change the bucket | scans 2 and 3 were sent with different forged values each time and counted against the same key; the 4th, sent with yet other forged values, still got **429**                                                                                   | `scan-route-db`, `quotaKey`, `clientIp` |
| 3   | A cache hit spends no quota                                                                         | with the key out of scans, re-requesting example.com and github.com (scanned minutes earlier) answered **200** with the stored report in about 140 ms; a site not in the cache answered 429                                                      | `scan-route-db`, `migration.sql`        |
| 4   | Global cap                                                                                          | with `SCAN_GLOBAL_DAILY_CAP=1` on the preview (deployed, then removed and redeployed): the first scan answered 200, the next two (other sites) **503 SCANNER_BUSY** with `Retry-After`, and those refused requests spent none of the key's scans | `scan-route-db`, `migration.sql`        |
| 5   | Sign-up is refused                                                                                  | `POST <backend-url>/auth/sign-up/email` with the publishable key answered **400 `EMAIL_PASSWORD_SIGN_UP_DISABLED`** ("Email and password sign up is not enabled"). No account was created                                                        | none (live only)                        |
| 6   | `anon` cannot call the RPCs                                                                         | `POST <backend-url>/rest/rpc/scan_begin`, `scan_finish`, `scan_maintenance` with only the publishable key (the way an attacker with the page's key would): **401, 42501 permission denied for function** each                                    | `migration.sql` ("who may call what")   |
| 7   | `anon` cannot read the tables                                                                       | `GET <backend-url>/rest/<table>` for all four tables: **404 PGRST205** (not in `public`); with `Accept-Profile: scan`: **406 PGRST106** ("Only the following schemas are exposed: public")                                                       | `migration.sql`                         |
| 8   | No key at all                                                                                       | **401 `invalid_credential`**                                                                                                                                                                                                                     | none                                    |
| 9   | Maintenance endpoint                                                                                | no header 401; wrong token 401; `GET` 405; correct bearer token **200** with `Cache-Control: no-store` and `{"success":true,"purged":{"quota_day":0,"global_day":0,"scan_cache":0,"scan_request":0}}`                                            | `maintenance`                           |
| 10  | Burst limiter                                                                                       | 7 requests in 10 s from one client: the 7th answered **429** with `Retry-After: 10` and no database call                                                                                                                                         | `scan-route-db`                         |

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
