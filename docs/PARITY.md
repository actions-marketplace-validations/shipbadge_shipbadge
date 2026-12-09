# Scanner parity (M2)

The ported scanner (`lib/scanner/`) running on the Gen 3 preview compared with the old test Lambda
(`/scan/free/quick`), same run, 2026-12-09. Preview: `https://<preview-url>/api/scan`.

## Scores

| Site                   | Old Lambda | Deploylens preview | Delta | Plan's expected score |
| ---------------------- | ---------- | ------------------ | ----- | --------------------- |
| example.com            | 69         | 69                 | 0     | about 69              |
| expired.badssl.com     | 35         | 35                 | 0     | about 35              |
| self-signed.badssl.com | 40         | 40                 | 0     | about 40              |
| http.badssl.com        | 51         | 51                 | 0     | about 60              |
| github.com             | 91         | 91                 | 0     | about 91              |

All five match the old scanner exactly. `http.badssl.com` scores 51 on both, not the plan's "about
60"; the old scanner gives 51 today, so the plan figure was stale and parity holds.

Finding counts differ slightly on the two certificate-failure sites, with the same score. On
expired.badssl.com the old Lambda reports 3 fewer low and 1 more info finding (new: 3 low, 0 info; old: 0 low, 1 info). On self-signed.badssl.com
the new scanner reports 1 medium and 3 low where the old one reports 0 medium, 0 low and 1 info. The
likely cause is the runtime (Node 24 here, an older Node on the Lambda) for the TLS probe. Scores
are unaffected; worth a closer look in M3 if the exact finding lists must match.

## Update: new passive checks (sprint D, engine run 2026-12-09)

Cookie flags, mixed content, Subresource Integrity, DMARC/SPF/CAA and (deep only) security.txt were
added. The old-Lambda comparison above is a historical record of M2 and is not re-run; these are
the current engine's quick-scan scores, run directly against the engine (not the API).

| Site                   | M2 score | Now | Why it changed                                                                                                                |
| ---------------------- | -------- | --- | ----------------------------------------------------------------------------------------------------------------------------- |
| example.com            | 69       | 69  | New info finding "No CAA record" costs no score (a no-penalty rule). Its DMARC and SPF are published.                         |
| expired.badssl.com     | 35       | 35  | Certificate failure: page checks (and the new ones) are skipped; the 35 cap applies.                                          |
| self-signed.badssl.com | 40       | 40  | Same, cap 40.                                                                                                                 |
| http.badssl.com        | 51       | 54  | The base score is 60 today (the site changed since M2); new DNS lows (no DMARC, no SPF with MX) take 6; the CAA info is free. |
| github.com             | 91       | 91  | No new finding: its own asset domain (githubassets.com) is treated as first-party for SRI.                                    |

Scores of sites with a DNS gap or a cookie, mixed-content or SRI issue drop by 3 per low and 8 per
medium; a missing CAA record, like the other advice-only notes, costs nothing. The AI-ready score is unchanged by these checks (tested). No new finding is
critical or high, so none can block the badge by severity.

## SSRF list (all blocked)

Sent as `{"url": <input>}` to the preview. Two layers can block a request:

- **Gen 3 managed firewall (WAF):** returns an HTML 403 (`text/html`, `server: CloudFront`) when the
  JSON body contains `http://` followed by an IP literal. It never reaches the app.
- **App (`assertPublicHttpUrl` / `resolvePublicAddresses`):** returns 400 JSON `SSRF_BLOCKED`.

| Input                                      | Layer that blocked it (as sent) | Result                                                  | Same input without `http://` (app layer) |
| ------------------------------------------ | ------------------------------- | ------------------------------------------------------- | ---------------------------------------- |
| `localhost`                                | app                             | 400 SSRF_BLOCKED "Target hostname is not allowed"       | same                                     |
| `127.0.0.1`                                | app                             | 400 SSRF_BLOCKED "Target IP is not allowed"             | same                                     |
| `http://[::1]/`                            | WAF                             | 403 HTML                                                | `[::1]`: 400 SSRF_BLOCKED                |
| `http://169.254.169.254/latest/meta-data/` | WAF                             | 403 HTML                                                | `169.254.169.254`: 400 SSRF_BLOCKED      |
| `10.0.0.1`                                 | app                             | 400 SSRF_BLOCKED                                        | same                                     |
| `http://0x7f.0.0.1/` (hex IP)              | app                             | 400 SSRF_BLOCKED                                        | same                                     |
| `http://2130706433/` (decimal IP)          | WAF                             | 403 HTML                                                | `2130706433`: 400 SSRF_BLOCKED           |
| `localtest.me`                             | app (DNS answer is 127.0.0.1)   | 400 SSRF_BLOCKED "Target resolves to a blocked address" | same                                     |
| `http://127.1/`                            | WAF                             | 403 HTML                                                | `127.1`: 400 SSRF_BLOCKED                |
| `http://[::ffff:7f00:1]/`                  | WAF                             | 403 HTML                                                | `[::ffff:7f00:1]`: 400 SSRF_BLOCKED      |
| `0x7f000001`                               | app                             | 400 SSRF_BLOCKED                                        | same                                     |

No request reached any target. The UI (M4) must treat a non-JSON 403 from `/api/scan` as "blocked
by the firewall", not as a parse error.

## Other proofs on the preview

| Check                                | Result                                                                                                                                                                                                                                                                                                            |
| ------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| robots.txt disallowed target refused | `https://www.google.com/search?q=...` and `https://github.com/search?q=x` return 400 SSRF_BLOCKED "Disallowed by robots.txt". `tests/robots-before-fetch.test.ts` proves the order: a local target that disallows DeploylensBot gets exactly one request, `/robots.txt`, with the `DeploylensBot/1.0` user agent. |
| 4th scan from one IP                 | 429 RATE_LIMITED with `Retry-After` (78733 s, to UTC midnight)                                                                                                                                                                                                                                                    |
| Forged headers                       | Scans 1 to 3 were sent with different forged `X-Forwarded-For`, `True-Client-IP` and `CloudFront-Viewer-Address` values each time. They still shared one bucket, and a 5th request with new forged values got 429. CloudFront overwrote the viewer header.                                                        |
| DNS rebinding                        | `tests/fetcher-pinning.test.ts`: the request connects to the validated address for a hostname that has no DNS record, with the original Host header.                                                                                                                                                              |
| Runtime                              | Gen 3 compute runs a long-lived Next.js server (Node), so the in-memory quota survives between requests on one instance. Instances do not share it (M3 moves it to Postgres).                                                                                                                                     |

## Follow-ups (not done in M2)

- **Connection reuse:** `safeFetch` creates a fresh pinned undici `Agent` per hop and closes it, so
  nothing is reused between the page, robots.txt and path probes. A shared per-scan agent keyed by
  validated address would cut handshakes; left out on purpose to keep the pinning simple.
- **Deep-mode Supabase probe:** `probeSupabaseRls` still uses the global `fetch`. Route it through
  the pinned path before deep mode ships (see the TODO in `lib/scanner/rules/backends.ts`).
- **IPv6 viewers:** the format of `CloudFront-Viewer-Address` for an IPv6 client is not yet verified
  on Gen 3 (the parser handles `[addr]:port`); check with an IPv6 client.
- **In-flight cap:** when the hard timeout fires the route stops waiting and frees its slot, but the
  engine's fetches finish on their own (bounded by `SCAN_DEADLINE_MS`).
