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

## M2: scanner CPU and latency on the preview

Measured 2026-12-09 on the `deploylens` preview (prebuilt deploy of the M2 scanner), from one
machine, scans one after another. `cpu_ms` is `process.cpuUsage()` (user plus system) around each
request, from the `scan_request` log line (`aws amplifygen3 logs get --filter scan_request`).
For this measurement only, a throwaway deploy raised the per-IP limits so one machine could run
many scans; the committed defaults (3 per IP per day, 300 global) were restored and redeployed
afterwards. Not committed.

| Metric                                                   | Value                                                                                |
| -------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| Scans measured (HTTP 200)                                | 24 (5 parity sites, 18 timing sites, 1 earlier)                                      |
| Latency p50 / p95 / max (client side, 18 distinct sites) | 513 ms / 4.2 s / 4.2 s                                                               |
| Latency, server side `durationMs` p50 / p95              | 370 ms / 4.1 s                                                                       |
| Slowest sites                                            | http.badssl.com 4.2 s, self-signed.badssl.com 2.6 to 4.3 s, expired.badssl.com 3.1 s |
| cpu_ms p50                                               | 52                                                                                   |
| cpu_ms p90                                               | 93                                                                                   |
| cpu_ms p95                                               | 97                                                                                   |
| cpu_ms mean                                              | 63                                                                                   |
| cpu_ms max                                               | 290 (the first request after a deploy, a cold server)                                |

Goal "p95 latency under 20 s": met, p95 is about 4 s.

### Scans per month inside 14,400 vCPU-seconds

14,400 vCPU-seconds is 14,400,000 CPU-ms.

| Basis             | cpu_ms per scan | Scans per month |
| ----------------- | --------------- | --------------- |
| p50               | 52              | about 277,000   |
| mean              | 63              | about 227,000   |
| p90               | 93              | about 155,000   |
| worst seen (cold) | 290             | about 49,600    |

At the global cap of 300 scans a day (9,000 a month) the scanner would use about 9,000 x 93 ms = 840 vCPU-seconds, under 6 percent of the allowance, so CPU is not the binding limit; the database BCU allowance is (M3).

Caveats: `process.cpuUsage()` is process-wide, so overlapping requests would inflate it; these runs
were sequential. It counts Node's work, not what the platform bills as compute duration; the real
figure is a console-only TODO (see the M1 table). Hostile or very large targets (deep mode is off)
were not measured.

### Deploy time for the M2 bundle

Prebuilt deploy of the M2 scanner: 18 to 34 s service-side, 26 s CLI wall time for the fastest run.

## M3: database wake latency and BCU

Measured 2026-12-09 on the `deploylens` preview, Postgres quota through the Data API
(`scan_begin` / `scan_finish`, SigV4 as `service_role`, no pool).

| Measure                                                                                           | Value                                                                                                                                 |
| ------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Latency of a request that needs the database after about 10 minutes idle (database asleep)        | 3.2 s (includes a cold compute instance and the first SigV4 credential lookup, which cost about 340 ms CPU)                           |
| The same request when warm (next three)                                                           | 281, 157, 190 ms (a cache hit: one `scan_begin` call)                                                                                 |
| Refused requests (429 or 503 from the database decision)                                          | 23 to 70 ms, 3 to 8 ms CPU                                                                                                            |
| First scan after a deploy (wake plus scan of example.com)                                         | 4.3 s total, 342 ms CPU                                                                                                               |
| Time allowed for the first database call / later calls                                            | 10 s / 5 s (`DB_FIRST_CALL_TIMEOUT_MS`, `DB_CALL_TIMEOUT_MS`)                                                                         |
| Backend BCU-hours this month, before M3 work (before the first M3 deploy, 21:20 PST)              | 0.26                                                                                                                                  |
| Backend BCU-hours this month, right after the M3 checks (about 60 scan/quota calls and 5 deploys) | 0.26 (sampled 21:42 PST)                                                                                                              |
| Backend BCU-hours, later                                                                          | TODO: the service lags usage by about an hour; re-run `aws amplifygen3 app get --app deploylens` after 22:45 PST and record the delta |

The 0.26 BCU-hours before M3 came from the M1 and M2 deploys, which start the backend each time.
The database sleeps after 5 idle minutes, so scattered calls cost a short wake each; the daily
keep-alive call is one such wake per day.

## Ops note: check BCU-hours daily

The backend pauses when its monthly BCU-hours run out, and nothing resumes it by itself
(`backend resume` is refused until the month resets). Until an alarm exists, run this once a day:

```bash
aws amplifygen3 app get --app deploylens --profile amplify-ops --region us-east-1 | grep -A2 "Database usage"
```

Read `BCU-hours this month` (it lags use by about an hour). If it passes about 70 percent of the
plan's allowance, tighten the limits (`SCAN_GLOBAL_DAILY_CAP`) and look for abuse in the
`scan_request` counts. No AWS alarm is created by this repository.
