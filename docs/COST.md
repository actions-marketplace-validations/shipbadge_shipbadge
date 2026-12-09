# Cost and allowance measurements (M1)

Measured 2026-12-08 on app `deploylens`, `preview` environment, us-east-1, Basic plan, profile
`amplify-ops`. Deployer: macOS arm64, Node 24.21, AWS CLI 2.43.3. Page: the M1 skeleton.

## (a) Prebuilt deploy vs source-build deploy

| Deploy                                              | Local adapter build | CLI wall time | Service total | "Built" step | Notes                                                                     |
| --------------------------------------------------- | ------------------- | ------------- | ------------- | ------------ | ------------------------------------------------------------------------- |
| Prebuilt #1 (first deploy ever, provisions backend) | 5 s                 | 110 s         | 36 s          | 1.2 s        | upload 2.2 s; migrations step 22 s                                        |
| Source build (`deploy`)                             | 0 s (server-side)   | 81 s          | 72 s          | 21 s         | upload 0.7 s; migrations step 41 s; `npm ci` + adapter run on the service |
| Prebuilt #2                                         | 5 s (reused)        | 91 s          | 81 s          | 1.2 s        | upload 2.1 s; migrations step 71 s                                        |

Reading: the build step itself is 1.2 s prebuilt vs 21 s source build, which is the compute that
`deploy --prebuilt` avoids. Total wall time is noisy: the "No migrations to apply" backend step
varied from 22 s to 71 s between runs (queueing and backend wake), so end-to-end time is not a
reliable prebuilt-vs-source comparison at this size. The saving that matters is the service-side
build time, which grows with app size; at M1 it is about 20 s per deploy. Only one source build was
run, as planned.

## (b) Usage and allowance figures the CLI exposes

| Figure                                                             | Value                                                                                  | Source                                                                              |
| ------------------------------------------------------------------ | -------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| Backend BCU-hours this month, after all deploys and Data API calls | 0.00 (sampled 17:50 PST, about 3 minutes after the last call)                          | `app get --app deploylens`, `Backend.DatabaseUsage.MonthlyBackendCapacityUnitHours` |
| BCU-hours before one call touching the DB                          | 0.00                                                                                   | `app get` before the call                                                           |
| BCU-hours after                                                    | 0.00 immediately; the service lags use by about an hour                                | see TODO below                                                                      |
| Branch storage                                                     | 8.0 MiB, then 8.3 MiB                                                                  | `branch get --name source-upload --env preview`                                     |
| Connections                                                        | 5                                                                                      | same                                                                                |
| Max backend capacity                                               | 1 BCU, backup retention 1 day (preview)                                                | `app get --output json`, `applied_backend_config.Database`                          |
| Compute duration (CPU time) used or remaining                      | not exposed by the CLI                                                                 | TODO: read in the console                                                           |
| Build minutes, requests, data transfer allowances                  | not exposed by the CLI                                                                 | TODO: read in the console                                                           |
| 100 BCU-hours cap, 5-minute idle sleep, 7-day pause                | not exposed as numbers by the CLI; documented in the skill's `backend-environments.md` | none                                                                                |

The "call that touches the DB" was a Data API request with the publishable key to
`<backend-url>/rest/` and to a nonexistent table (HTTP 200 and PGRST205). `db query` could not run
because this machine has no Docker and no `psql`.

| TODO                 | What                                                                                                                                                     |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BCU after a DB call  | Re-run `aws amplifygen3 app get --app deploylens` an hour or more after a DB-touching call and record the delta. Repeat after M3 when real tables exist. |
| Console-only numbers | Compute duration, requests and transfer.                                                                                                                 |

## (c) Does a prebuilt made on macOS arm64 run on Gen 3?

Yes. Preview `/` and `/api/health` answered 200 from prebuilt deployments `b7gtn35tkl` and
`8ilfiwecbc`. Settings: `images.unoptimized: true` in `next.config.ts`; no native add-ons of our own.

Caveat found: `.amplify/compute/default/node_modules/@img/sharp-darwin-arm64` (a macOS `.node`
binary) and `sharp-libvips-darwin-arm64` are bundled into the prebuilt, because Next.js lists `sharp`
as an optional dependency. They never load with `images.unoptimized`, so the app runs. Do not add any
native dependency without building the prebuilt on Linux x64 (for example in GitHub Actions) first.
