# Security headers, indexability and the UI shell (M4)

Headers are set for every route in `next.config.ts` (`headers()`), so they apply to pages, the API
and static files that the adapter serves.

| Header                            | Value                                                                    |
| --------------------------------- | ------------------------------------------------------------------------ |
| `Content-Security-Policy`         | see below                                                                |
| `X-Frame-Options`                 | `DENY` (CSP `frame-ancestors 'none'` as well)                            |
| `X-Content-Type-Options`          | `nosniff`                                                                |
| `Referrer-Policy`                 | `strict-origin-when-cross-origin`                                        |
| `Permissions-Policy`              | camera, microphone, geolocation, payment, usb all off                    |
| `Strict-Transport-Security`       | `max-age=63072000; includeSubDomains` (no `preload`; add it at the apex) |
| `X-Robots-Tag: noindex, nofollow` | only while `SITE_INDEXABLE` is not `true` (see below)                    |

## CSP and the two `'unsafe-inline'` entries

```
default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';
img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self';
form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests
```

- **No `'unsafe-eval'`** in production. Next's dev server needs it, so it is added only when
  `NODE_ENV` is not `production`.
- **`script-src 'unsafe-inline'`**: Next.js inlines its bootstrap and flight-data scripts in every
  page. Nonces would make every page render per request, which turns the prerendered pages (served
  from the CDN with no compute) into compute routes. On a metered free tier that is the wrong
  trade. The JSON-LD blocks are `type="application/ld+json"` data blocks, which CSP does not treat
  as scripts.
- **`style-src 'unsafe-inline'`**: MUI uses emotion, which injects `<style>` tags at runtime.
- Everything else is `'self'`: no third-party scripts, fonts, analytics or frames. The scan call is
  same-origin (`POST /api/scan`).

Revisit before launch: a hash-based CSP (Next's `experimental.sri`) would remove `script-src
'unsafe-inline'` without giving up static pages.

## Keeping the site out of search results until launch

`SITE_INDEXABLE` (read in `lib/site.ts`, **at build time**) defaults to false:

- every page has `<meta name="robots" content="noindex, nofollow">` (root layout metadata), and
- every response has `X-Robots-Tag: noindex, nofollow`.

`robots.txt` allows all crawlers on purpose: a crawler that is blocked cannot see the `noindex`.
To launch, build with `SITE_INDEXABLE=true` (prebuilt deploys are built on the deploying machine, so
set it there) and deploy.

## Where the constants live

`lib/site.ts` is the only place for the canonical origin (`SITE_URL`), the repository (`REPO_URL`),
the contact route (`CONTACT_URL`, the repository's issues page), the bot user agent and the "last
updated" date. `public/llms.txt` and `public/.well-known/security.txt` are static files, so they
repeat these values; `tests/site.test.tsx` fails if they drift.

## UI layout

- `app/` pages: `/` (landing), `/scan`, `/bot`, `/acceptable-use`, `/terms`, `/privacy`,
  `/disclaimer`. All are prerendered. The legal pages and `/bot` are server components built from
  `components/legal/LegalKit.tsx`.
- `components/` holds the ported UI (`SiteNav`, `SiteFooter`, `SiteLayout`, `ReportView`,
  `ScanBar`, `ScanClient`, `landing/*`). `lib/ui/` holds the framework-free parts (grade, fix prompt,
  scan service, content, theme tokens).
- The landing page hands a URL to `/scan` through a one-shot `sessionStorage` entry. There is no
  URL parameter that starts a scan (`?url=` only pre-fills the box); a shared link must not spend
  someone else's quota.
- `/og.png` is rendered once at build time with `next/og`.
