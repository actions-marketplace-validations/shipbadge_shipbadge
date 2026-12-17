# shipbadge (CLI)

Free passive exposure scan for a public site, from the command line or CI. Zero dependencies, Node 18 or newer.

```bash
npx shipbadge https://staging.your-app.example
```

Or install it globally with `npm install -g shipbadge`, then run `shipbadge <url>`.

Options: `--json`, `--fail-on critical|high|medium|low|none` (default `high`), `--api <url>`,
`--allow-stale`.
Exit codes: `0` success, `1` finding at or above `--fail-on`, `2` usage, network or other API error,
`3` rate or site limit (429), scanner busy (503) or stale result without `--allow-stale`,
`4` unexpected internal error.

Pass `--allow-stale` to evaluate a stored report when the site has reached its daily scan limit.

Only scan sites you own or are authorized to test. See https://shipbadge.com/methodology.

Source: https://github.com/shipbadge/shipbadge (`packages/cli`). Licensed under Apache-2.0.
