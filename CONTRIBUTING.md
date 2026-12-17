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

Run the same checks CI runs in its `check` job, and make sure they pass:

```bash
npm run lint
npm run format:check
npm run typecheck
npm test                           # unit and integration tests (Vitest)
npm run build                      # production build
npx playwright install chromium    # once, for the end-to-end tests
npm run test:e2e                   # end-to-end tests (Playwright)
```

The end-to-end tests need Playwright's Chromium and a production build from `npm run build`,
because `playwright.config.ts` starts `next start`. If you cannot install the browser locally, you
can skip them; CI runs them on every pull request.

## Pull requests

1. Fork the repo and open the pull request from a branch in your fork. Maintainers with write
   access may use a branch in this repository instead.
2. Keep each pull request to one focused change.
3. Describe what changed and why, and link related issues.
4. Keep commits small and their messages clear.
5. A maintainer reviews the pull request and may ask for changes.

Commit under your own name and email; you do not need to change them. CI's `author-check` job, which
allows only the project identity on commits, covers only commits that maintainers push to this
repository. It is skipped for pull requests from forks.

If you use a coding agent, point it at [`AGENTS.md`](AGENTS.md) for the repo rules.

## Scanning

Only scan sites you own or are authorized to test, including while you develop or test a change.

## Code of conduct

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Do not report vulnerabilities in public issues or pull requests. Follow [`SECURITY.md`](SECURITY.md)
to report them privately.
