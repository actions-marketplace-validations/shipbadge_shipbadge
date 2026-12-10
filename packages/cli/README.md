# deploylens (CLI)

Free passive exposure scan for a public site, from the command line or CI. Zero dependencies, Node 18 or newer.

```bash
node bin/deploylens.mjs https://staging.your-app.example # from a clone of the repository
```

An npm package is coming soon.

Options: `--json`, `--fail-on critical|high|medium|low|none` (default `high`), `--api <url>`.
Exit codes: `0` ok, `1` a finding at or above `--fail-on`, `2` usage or network error, `3` rate limited
(the free scan limit is per IP address).

Only scan sites you own or are authorized to test. See https://deploylens.app/methodology.
