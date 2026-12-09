# Performance notes (2026-12-09)

## JavaScript weight

Measured from the prerendered pages of the adapter output (`.amplify/static`): every script the page
references, summed. Compressed sizes are `gzip -9` and `brotli` of the same files (what a CDN with
compression on would send).

| Page             | Before (raw / gzip / br) | After (raw / gzip / br) |
| ---------------- | ------------------------ | ----------------------- |
| `/`              | 806 / 261 / 227 KB       | 700 / 223 / 193 KB      |
| `/scan`          | 823 / 267 / 232 KB       | 743 / 239 / 207 KB      |
| `/bot`, legal x4 | 735 / 235 / 204 KB       | 677 / 214 / 186 KB      |

What changed: the static landing sections, footer, logo, FAQ and legal building blocks are server
components (their code no longer ships); the report view and the AI-ready card load with
`next/dynamic` only after a scan; the slide-out menu loads on first use; the nine icons are inline
SVG (no `@mui/icons-material`, no `SvgIcon`); the nav buttons are plain buttons instead of MUI
`IconButton`; the tooltip is split out of the shared report parts. `@mui/material` is listed in
`optimizePackageImports`.

Server components move their markup from script code into the page's inline data, so the HTML grows
(`/` from 107 KB to 156 KB raw) while the scripts shrink more than that; with compression on, the
HTML is about 28 KB gzip.

Most of what remains is the framework (React DOM, the Next.js client, about 500 KB) and the MUI and
emotion runtime that every styled `Box` needs. Going lower means replacing MUI styling on the static
pages, which would change the code far more than the UI.

## Compression

The preview serves HTML, scripts and text files with no `content-encoding`, even with
`Accept-Encoding: br, gzip`; responses carry `content-length`, and static and compute responses are
both uncompressed. Findings:

- Compression is a CDN setting. The `aws-amplify` skill's references and `aws amplifygen3 help`
  (`app edit`, `env edit`, `deploy`, `cache`) list no compression option; `amplify.jsonc` has
  `deploy`, `backend`, `routes` and `cache_key`, and no headers or encoding setting.
- Nothing in the app disables it: no `Cache-Control: no-transform`, no `Content-Encoding`, and the
  content types are compressible. The Next.js `compress` option only affects the compute handler,
  and compute responses (for example `/api/capabilities`) are also sent uncompressed.
- Pre-compressing the static files and forcing `Content-Encoding` with `headers()` was not tried: it
  would break clients that do not send `Accept-Encoding` (curl, many AI agents reading `/llms.txt`).

What is needed from the platform: automatic compression (gzip and Brotli) enabled on the Amplify
Gen 3 CDN for `text/*`, `application/javascript` and `application/json`, with `Accept-Encoding` in
the cache key. This is the one step that cannot be done from the repo, the CLI or the deploy
configuration; it needs the Amplify Gen 3 service team (or a console setting, if one exists that
the CLI does not expose).
