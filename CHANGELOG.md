# Changelog

The `v1.0.x` tags cover the GitHub Action. The npm CLI is versioned separately.

## [v1.0.2](https://github.com/shipbadge/shipbadge/releases/tag/v1.0.2) — 2026-12-17

- Bundles CLI 0.1.1: an address the firewall blocks now gets a clear message instead of
  "the API answered HTTP 403". Exit codes are unchanged.

## [v1.0.1](https://github.com/shipbadge/shipbadge/releases/tag/v1.0.1) — 2026-12-15

- Docs only, the Action is unchanged: the free limit is 10 scans per day per IP, and the CLI is on npm.

## [v1.0.0](https://github.com/shipbadge/shipbadge/releases/tag/v1.0.0) — 2026-12-11

- Released `shipbadge/shipbadge@v1` with a configurable finding threshold (`fail-on`, default `high`).
- Added a job summary and `score` and `ai-score` outputs for evaluated reports, when available.
- Rate limits, a busy scanner and stale reports produce a warning instead of failing the job.
  Set `allow-stale: true` to evaluate a stored result.
