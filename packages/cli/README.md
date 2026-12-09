# deploylens (CLI)

Free passive exposure scan for a public site, from the command line or CI. Zero dependencies, Node 20 or newer.

```bash
npx deploylens https://staging.your-app.example          # once published to npm
node bin/deploylens.mjs https://staging.your-app.example # from a checkout of the repository
```

Options: `--json`, `--fail-on critical|high|medium|low|none` (default `high`), `--api <url>`.
Exit codes: `0` ok, `1` a finding at or above `--fail-on`, `2` usage or network error, `3` rate limited
(the free scan limit is per IP address).

Only scan sites you own or are authorized to test. See https://deploylens.app/methodology.
