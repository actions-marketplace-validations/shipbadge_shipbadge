# Contributing to Shipbadge

Thanks for helping. Small, focused changes are the easiest to review and merge.

## Ways to help

- **Bug reports.** Open an [issue](https://github.com/shipbadge/shipbadge/issues/new/choose) with
  what happened, steps to reproduce and what you expected.
- **Docs.** Fix something unclear or out of date in the README, the CLI docs or the code comments.
- **Code.** Fix a bug or add a check. For a bigger change, open an issue first so we can agree on
  the approach before you spend time on it.

## Dev setup

- Node 24 (see [`.nvmrc`](.nvmrc))

```bash
npm ci
npm run dev   # http://localhost:3000
```

The UI, the scanner engine and the tests run without a backend. A real `POST /api/scan` needs the
database settings described in [Run locally](README.md#run-locally) in the README.

## Before you open a pull request

Run these and make sure they pass:

```bash
npm run lint
npm run typecheck
npm test
npm run format:check
```

If you can, also run the end-to-end tests with `npm run test:e2e` (Playwright).

## Pull requests

1. Fork the repo, or create a branch if you have write access.
2. Keep each pull request to one focused change.
3. Describe what changed and why, and link related issues.
4. Keep commits small and their messages clear.
5. A maintainer reviews the pull request and may ask for changes.

If you use a coding agent, point it at [`AGENTS.md`](AGENTS.md) for the repo rules.

## Scanning

Only scan sites you own or are authorized to test, including while you develop or test a change.

## Code of conduct

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Do not report vulnerabilities in public issues or pull requests. Follow [`SECURITY.md`](SECURITY.md)
to report them privately.
