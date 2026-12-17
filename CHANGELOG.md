# Changelog

The `v1.0.x` tags cover the GitHub Action. The npm CLI is versioned separately.

## [v1.0.0](https://github.com/shipbadge/shipbadge/releases/tag/v1.0.0) — 2026-12-11

- Released `shipbadge/shipbadge@v1` with a configurable finding threshold (`fail-on`, default `high`).
- Added a job summary and `score` and `ai-score` outputs for evaluated reports, when available.
- Rate limits, a busy scanner and stale reports produce a warning instead of failing the job.
  Set `allow-stale: true` to evaluate a stored result.
