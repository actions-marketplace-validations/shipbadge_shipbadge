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

| Step                                            | Skill guidance used                                                                                                              | Command                                                                                                                  |
| ----------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| Check credentials and app-name collision        | `getting-started.md` Step 1, Option C (run `app get` before a project's first deploy so a deploy cannot hit another app)         | `aws amplifygen3 app list`, `aws amplifygen3 app get --app deploylens`                                                   |
| Init the Gen 3 backend                          | `backend-start.md` "The usual workflow" step 1, `backend-local-setup.md` (`local init`)                                          | `aws amplifygen3 local init --type fullstack --app deploylens`                                                           |
| Sign-in config, no public sign-up               | `backend-auth-config.md`, `backend-auth-signup-email.md` (invite-only: `emailAndPassword.disableSignUp`)                         | edit `backend.auth` in `amplify.jsonc`                                                                                   |
| Prebuilt deploy config, no git auto-build       | `deployment-ci-cd.md` "Prebuilt Asset Deployment"; `getting-started.md` Step 4 is optional and was skipped                       | `deploy` block in `amplify.jsonc`; no `app edit --git`                                                                   |
| Create the app                                  | `getting-started.md` Step 2, `core-app.md`                                                                                       | `aws amplifygen3 create --name deploylens`                                                                               |
| Build the Next.js adapter output                | `getting-started.md` "Framework Adapters" (`npm run build` alone does not write `.amplify/`)                                     | `npx @aws-amplifygen3/adapter-nextjs`                                                                                    |
| Deploy to preview, prebuilt                     | `deployment-ci-cd.md`, `deployment-deploy.md` (default environment is `preview`)                                                 | `aws amplifygen3 deploy --prebuilt`                                                                                      |
| One source-build deploy for the cost comparison | `getting-started.md` Step 3                                                                                                      | `aws amplifygen3 deploy`                                                                                                 |
| Read usage and allowance figures                | `backend-environments.md` "How much compute a backend used"                                                                      | `aws amplifygen3 app get --app deploylens`, `branch get --name source-upload --env preview`, `backend info -e preview`   |
| Database access check                           | `backend-endpoint.md`, `backend-auth-data-api.md` (Data API at `<endpoint>/rest/<table>`)                                        | `curl` with the publishable key against `/health` and `/rest/`                                                           |
| M2: confirm app/backend state before deploying  | `getting-started.md` Option C (`app get` first)                                                                                  | `aws amplifygen3 app get --app deploylens`                                                                               |
| M2: deploy the scanner to preview, prebuilt     | `deployment-ci-cd.md` "Prebuilt Asset Deployment" (the adapter must run first; `npm run build` alone does not write `.amplify/`) | `npx @aws-amplifygen3/adapter-nextjs`, `aws amplifygen3 deploy --prebuilt` (4 deploys: normal, measurement build, final) |
| M2: read runtime logs for `cpu_ms`              | `logs.md` ("get" is the default subcommand; `--filter` is a CloudWatch filter)                                                   | `aws amplifygen3 logs get -e preview --since 15m --filter scan_request`                                                  |

Every command above ran with `--profile amplify-ops --region us-east-1` and `AWS_AMPLIFY_TELEMETRY=0`.
Production was never deployed to.
