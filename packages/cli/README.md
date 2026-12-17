# shipbadge (CLI)

Free passive exposure scan for a public site, from the command line or CI. Zero dependencies, Node 18 or newer.

```bash
npx shipbadge https://staging.your-app.example
```

Or install it globally with `npm install -g shipbadge`, then run `shipbadge <url>`.

Options: `--json`, `--fail-on critical|high|medium|low|none` (default `high`), `--api <url>`,
`--allow-stale`.
Exit codes: `0` ok, `1` a finding at or above `--fail-on`, `2` usage or network error, `3` rate limited
or only a stale stored result available (the free scan limit is per IP address; `--allow-stale`
evaluates a stale result instead), `4` unexpected internal error.

Only scan sites you own or are authorized to test. See https://shipbadge.com/methodology.

Source: https://github.com/shipbadge/shipbadge (`packages/cli`). Licensed under Apache-2.0.
