# AWS Agent Toolkit usage (`aws-amplify` skill)

Deploylens is an entry to the AWS "Amplify Your Ideas" hackathon. All Amplify Gen 3 work in this
repo is driven by the `aws-amplify` skill from the AWS Agent Toolkit, installed for Claude Code at
`~/.claude/skills/aws-amplify`. Commits that used it are tagged `[amplify-skill]`.

## Install proof

Output of listing the installed skills (2026-12-08):

```json
{
  "skills": [
    {
      "agent": "Claude Code",
      "name": "aws-amplify",
      "path": "~/.claude/skills/aws-amplify/SKILL.md"
    }
  ]
}
```

## Where the skill was used

| Step                                                                 | Skill guidance used                                                                                                                               | Command                                                                                                                                             |
| -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| Check credentials and app-name collision                             | `getting-started.md` Step 1, Option C (run `app get` before a project's first deploy so a deploy cannot hit another app)                          | `aws amplifygen3 app list`, `aws amplifygen3 app get --app deploylens`                                                                              |
| Init the Gen 3 backend                                               | `backend-start.md` "The usual workflow" step 1, `backend-local-setup.md` (`local init`)                                                           | `aws amplifygen3 local init --type fullstack --app deploylens`                                                                                      |
| Sign-in config, no public sign-up                                    | `backend-auth-config.md`, `backend-auth-signup-email.md` (invite-only: `emailAndPassword.disableSignUp`)                                          | edit `backend.auth` in `amplify.jsonc`                                                                                                              |
| Prebuilt deploy config, no git auto-build                            | `deployment-ci-cd.md` "Prebuilt Asset Deployment"; `getting-started.md` Step 4 is optional and was skipped                                        | `deploy` block in `amplify.jsonc`; no `app edit --git`                                                                                              |
| Create the app                                                       | `getting-started.md` Step 2, `core-app.md`                                                                                                        | `aws amplifygen3 create --name deploylens`                                                                                                          |
| Build the Next.js adapter output                                     | `getting-started.md` "Framework Adapters" (`npm run build` alone does not write `.amplify/`)                                                      | `npx @aws-amplifygen3/adapter-nextjs`                                                                                                               |
| Deploy to preview, prebuilt                                          | `deployment-ci-cd.md`, `deployment-deploy.md` (default environment is `preview`)                                                                  | `aws amplifygen3 deploy --prebuilt`                                                                                                                 |
| One source-build deploy for the cost comparison                      | `getting-started.md` Step 3                                                                                                                       | `aws amplifygen3 deploy`                                                                                                                            |
| Read usage and allowance figures                                     | `backend-environments.md` "How much compute a backend used"                                                                                       | `aws amplifygen3 app get --app deploylens`, `branch get --name source-upload --env preview`, `backend info -e preview`                              |
| Database access check                                                | `backend-endpoint.md`, `backend-auth-data-api.md` (Data API at `<endpoint>/rest/<table>`)                                                         | `curl` with the publishable key against `/health` and `/rest/`                                                                                      |
| M2: confirm app/backend state before deploying                       | `getting-started.md` Option C (`app get` first)                                                                                                   | `aws amplifygen3 app get --app deploylens`                                                                                                          |
| M2: deploy the scanner to preview, prebuilt                          | `deployment-ci-cd.md` "Prebuilt Asset Deployment" (the adapter must run first; `npm run build` alone does not write `.amplify/`)                  | `npx @aws-amplifygen3/adapter-nextjs`, `aws amplifygen3 deploy --prebuilt` (4 deploys: normal, measurement build, final)                            |
| M2: read runtime logs for `cpu_ms`                                   | `logs.md` ("get" is the default subcommand; `--filter` is a CloudWatch filter)                                                                    | `aws amplifygen3 logs get -e preview --since 15m --filter scan_request`                                                                             |
| M3: create the migration file                                        | `backend-migrations-create.md` (names, one transaction per file, tables in a private schema, grants, RLS on, never edit an applied file)          | `aws amplifygen3 local migration create --description "deploylens init"`                                                                            |
| M3: private tables behind definer functions                          | `backend-auth-grants-rls.md` ("SECURITY DEFINER functions": own schema, `set search_path = ''`, qualified names, grant `execute` to one role)     | SQL in `migrations/20261209052004_deploylens_init.sql`                                                                                              |
| M3: server code reaches the database as service_role                 | `backend-sdk-admin.md` ("Keys and credentials": `createClient` with `awsCredentialsProvider`, no secret key), `backend-auth-keys.md`              | `createClient(url, { awsCredentialsProvider: fromNodeProviderChain() })` in `lib/server/db.ts`                                                      |
| M3: secrets on the preview environment                               | `core-var.md` (secret values piped on stdin, take effect on the next deployment)                                                                  | `var set QUOTA_HMAC_KEY --secret -e preview`, `var set MAINTENANCE_TOKEN --secret -e preview` (values never printed or committed)                   |
| M3: apply the migration by deploying                                 | `deployment-ci-cd.md` (a prebuilt deploy carries `migrations/`)                                                                                   | `aws amplifygen3 deploy --prebuilt` ("1 migration applied")                                                                                         |
| M3: temporary global cap for a check                                 | `core-var.md`                                                                                                                                     | `var set SCAN_GLOBAL_DAILY_CAP 1 -e preview`, deploy, then `var unset SCAN_GLOBAL_DAILY_CAP -e preview`, deploy                                     |
| M3: attacker view and sign-up check                                  | `backend-auth-data-api.md`, `backend-auth-signup-email.md` (`disableSignUp` returns 400 `EMAIL_PASSWORD_SIGN_UP_DISABLED`), `backend-endpoint.md` | `curl` against `<backend-url>/rest/rpc/*`, `/rest/<table>`, `/auth/sign-up/email` with the publishable key                                          |
| M3: usage and branch state                                           | `backend-environments.md`                                                                                                                         | `app get`, `branch get --name source-upload --env preview`, `backend info -e preview`                                                               |
| M3: blocked step                                                     | `backend-database-cloud.md` (`db token`, `db query` need AWS Sign-In and a container)                                                             | `aws amplifygen3 db token --env preview` refused for `amplify-ops` (see QUOTA-CHECKS.md)                                                            |
| M3 review: second migration for the wider bucket and abandoned scans | `backend-migrations-create.md` (a new file sorts after every applied one; never edit an applied file)                                             | `aws amplifygen3 local migration create --description "deploylens hardening"`, deployed with `deploy --prebuilt` ("1 migration applied, 1 skipped") |
| M3 review: rotate the secrets                                        | `core-var.md` (secret on stdin, effective on the next deployment)                                                                                 | `var set QUOTA_HMAC_KEY --secret -e preview`, `var set MAINTENANCE_TOKEN --secret -e preview`                                                       |

Every command above ran with `--profile amplify-ops --region us-east-1` and `AWS_AMPLIFY_TELEMETRY=0`.
Production was never deployed to.
