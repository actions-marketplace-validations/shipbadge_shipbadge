# Agent instructions for Deploylens

## Amplify work: load the `aws-amplify` skill

For ALL AWS Amplify work in this repo (init, `amplify.jsonc`, backend, migrations, deploys,
environments, logs), load the `aws-amplify` skill first and follow its references. Do not guess
Amplify Gen 3 commands. Record each use in `docs/AGENT-TOOLKIT.md` and tag the commit
`[amplify-skill]`.

Rules that apply here:

- Use the Gen 3 CLI (`aws amplifygen3`) only. Never mix in Gen 2 (`npx ampx`).
- Deploy to `preview` only. Production deploys, custom domains and deletes need the owner's explicit yes.
- Deploys are prebuilt: `npx @aws-amplifygen3/adapter-nextjs` then `aws amplifygen3 deploy --prebuilt`.
- No git auto-build is connected to the Amplify app.
- Schema changes are new files in `migrations/`; never edit an applied one.

## House-standard deviations

This repo deliberately differs from the usual house standards:

- **MUI, not Tailwind.** UI uses MUI with `@mui/material-nextjs` (`AppRouterCacheProvider`).
- **`amplify.jsonc`, not `amplify.yml`.** Gen 3 config lives in `amplify.jsonc`.
- **Node 24** (`.nvmrc`, `engines`), matching the Amplify Gen 3 build runtime.

## Commands

`npm run lint`, `npm run typecheck`, `npm test`, `npm run build`, `npm run format:check`.

## Hygiene

No wallet addresses, payment-protocol code, personal emails or internal hostnames in tracked files.
CI enforces this with a denylist.
