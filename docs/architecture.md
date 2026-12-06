# Architecture

SIEM Lite is a serverless pipeline: detection and response on the operational path, analytics and an
API/dashboard on the query path (read-only, except the admin-only incident status change). Everything is defined in Terraform (`backend/infra`), one `.tf`
file per service.

## Overview

```mermaid
flowchart LR
    subgraph Detect["Detection and response"]
        CT[CloudTrail] --> EB[EventBridge]
        EB --> DET[Lambda detection]
        DET --> TT[(threshold_tracker)]
        DET -->|first HIGH, first CRITICAL per window| SNS[SNS alerts]
        DET -->|critical action| SOAR[Lambda SOAR-lite]
        TT -- TTL expiry --> STR[DynamoDB Streams]
        STR --> CON[Lambda consolidator]
        CON <-.-> BR[Bedrock]
        CON --> IR[(incident_reports)]
    end

    subgraph Analytics["Analytics (incremental)"]
        IR -- Streams INSERT --> EXP[Lambda incident_exporter]
        EXP --> RAW[(S3 raw)]
        EXP --> PROC[(S3 processed<br/>JSON Lines)]
        PROC --> GLUE[Glue Data Catalog<br/>partition projection]
        PROC --> CMP[Lambda compaction<br/>daily 00:30 UTC]
        CMP --> PQ[(S3 processed<br/>parquet/)]
        PQ --> GLUE
        GLUE --> ATH[Athena]
        ATH --> WSUM[Lambda weekly_summary] --> SNS2[SNS weekly report, text]
        WSUM --> REP[(S3 reports<br/>report.json)]
        REP -- S3 event --> REN[Lambda report_renderer<br/>container image, LaTeX]
        REN --> REPDF[(S3 reports<br/>report.pdf)]
    end

    subgraph Query["Query path"]
        USER([Analyst]) --> COG[Cognito<br/>hosted login]
        USER -->|Bearer access token| APIGW[API Gateway HTTP API<br/>JWT authorizer]
        APIGW --> L1[Lambda incidents]
        APIGW --> L2[Lambda stats]
        APIGW --> L3[Lambda analytics]
        APIGW --> L4[Lambda health]
        APIGW --> L5[Lambda reports]
        L5 -. list, read, presign .-> REP
        L1 --> IR
        L2 --> IR
        L2 <--> CACHE[(api_cache)]
        L3 <--> CACHE
        L3 --> ATH
    end
```

The detection tier, SOAR-lite and Bedrock triage are described in the [README](../README.md#pipeline-walkthrough).
This document covers what sits behind the incident table.

## Threshold tracker items

`threshold_tracker` has the key `(userIdentity, sourceIPAddress)` and holds two kinds of items per user, both
with the same 15-minute sliding TTL:

| Item | Sort key | Written by | Used for |
|---|---|---|---|
| Per-IP | the real source IP | every event | per-IP incident, SOAR `defensiveActions` |
| Aggregate | `ALL` (`scoring.AGGREGATE_SK`) | every event, same increment | severity, alerts, correlated incident |

The aggregate item also has `sourceIPs` (a string set) and `alertedRank` (the highest severity already emailed,
LOW=1 to CRITICAL=4). The detector sends an alert only if a conditional write moves `alertedRank` up, so there is
at most one email per severity level, user and window. SOAR is invoked for every critical event, outside that
dedupe. When the aggregate item expires, the consolidator writes a correlated incident only if `sourceIPs` has
two or more addresses (`sourceIPAddress = MULTIPLE`, `correlation = ip-rotation`, `sourceIPs` as a list). The
Streams filter (TTL removals only) matches the aggregate items too, and no IAM change is needed: conditional
`UpdateItem` uses the same permission.

### Correlation bonuses (1.2)

After the aggregate write (which returns the whole item, `ALL_NEW`), `shared/correlation.py` evaluates the
sequence rules and diversity tiers on it. For each rule that holds and is not in `firedSequences`, the detector
creates the `bonuses` map if needed and then does one conditional update:
`SET globalCounts = globalCounts + :bonus, bonuses.<id> = :bonus ADD firedSequences :rule` with the condition
`attribute_not_exists(firedSequences) OR NOT contains(firedSequences, :rule)`. If two events evaluate the same
snapshot, the second update fails its condition and adds nothing. The severity is then computed from the
`globalCounts` returned by the last bonus update, so the alert dedupe and SOAR logic are unchanged (SOAR still
depends only on the event name). Per-IP items never get `bonuses` or `firedSequences`.

When the aggregate item expires, the consolidator writes an incident if it has two or more IPs (as before) or at
least one fired rule. With one IP and bonuses the incident has `sourceIPAddress` = that IP and `correlation =
sequence`; the per-IP incident for the same window is still written. The incident carries `bonuses`,
`firedSequences`, the technique list of the fired rules and bonus lines in `actionScores`.

Cost: one more item and about four more write requests per event (on-demand). Negligible at this volume.

## Data flow of an incident

1. The consolidator writes one item to `incident_reports` (PK `severity`, SK `timestamp`, permanent).
2. DynamoDB Streams (INSERT only) invokes `incident_exporter` within seconds.
3. The exporter writes two objects per incident:
   - **raw**: the original event, `year=YYYY/month=MM/day=DD/<incidentId>.json`. Untouched, for audit or
     reprocessing.
   - **processed**: one curated, flat JSON line under `incidents/day=YYYY-MM-DD/<incidentId>.json`
     (lower-case columns, `actionnames` as a set, `responsetaken` boolean, `hourutc`, ...). This is what
     Athena reads.
4. The Glue table `incidents` uses **partition projection** (a single date partition `day` is computed from the
   query, no crawler and no `MSCK REPAIR`), so a new object is queryable as soon as it lands.
5. The dashboard polls `GET /stats`; when `lastIncidentAt` changes it reloads the feed and the analytics.

Result: the analytics are as fresh as the last incident (raw is the source of truth, processed is the curated
projection).

### Parquet compaction and the watermark

JSON lines are the landing format: they make new incidents queryable within seconds. Once a day is over, a
daily job turns it into Parquet:

1. The Lambda `compaction` runs at 00:30 UTC (EventBridge `cron(30 0 * * ? *)`). It reads the **watermark**, the
   last day already compacted, stored as the item `compaction#watermark` in the `api_cache` table (no `ttl`
   attribute, so it never expires, and the API cache logic only touches its own keys).
2. For each day from watermark + 1 up to yesterday (UTC; the very first run starts 90 days back, the longest
   analytics window) it deletes `parquet/day=D/`, runs `INSERT INTO incidents_parquet SELECT <columns>, day FROM
   incidents WHERE day = 'D'`, waits for Athena, and only then moves the watermark to D. A day with no
   incidents advances too. A failed or timed-out day (the query is stopped) leaves the watermark, and the next
   run retries it, so re-runs are idempotent. With less than 60 s left the Lambda stops without failing and the
   next run continues.
3. `incidents_parquet` is a second Glue table with the same columns, Snappy-compressed Parquet under
   `s3://<processed>/parquet/` and the same `day` partition projection.
4. Readers (the four analytics reports and `weekly_summary`) read the watermark W and build the source in
   Python: `incidents_parquet` for `day BETWEEN start AND least(end, W)` `UNION ALL` `incidents` for `day
   BETWEEN greatest(start, W+1) AND end`, with literal dates in both branches so partition pruning still works. A
   branch with an empty range is left out, and with no watermark (or if reading it fails) only the JSON table
   is queried, which is always complete. The JSON lines are never deleted, so the watermark can only make
   queries faster, never wrong. The cache version rule is unchanged.

A manual backfill (`scripts/compact-backfill.sh [FROM] [TO]`) passes `{"from", "to"}` to the same function. The
range never goes past yesterday, and the watermark moves only over a contiguous run (a backfill of days before
it compacts them again without moving it backwards; a range that leaves a gap compacts its days but does not
claim the days in between). Re-compacting a day at or before the watermark briefly leaves that day empty in
Parquet, so run backfills when nobody is looking at the dashboard.

## Weekly PDF report

```
EventBridge (Sun 07:00 UTC) -> weekly_summary
    Athena (7 days) -> aggregates -> Bedrock (JSON: overview, patterns, recommendation)
    -> s3://<reports>/reports/<date>/report.json        (<date> = last day of the window, UTC)
    -> SNS email (text, with a line saying the PDF is in the dashboard)
S3 event (prefix reports/, suffix report.json) -> report_renderer (container image, arm64)
    -> fills report.tex, runs pdflatex twice -> s3://<reports>/reports/<date>/report.pdf
Dashboard -> GET /reports, GET /reports/{date} -> presigned URL (5 min) -> browser downloads the PDF
```

- **Data first, PDF second.** `weekly_summary` writes `report.json` (version 1: period, totals, top IPs and
  techniques with ATT&CK names, the three narrative sections, the model id) and never renders anything. A week
  without incidents also writes a report (with a fixed text and no Bedrock call). If Bedrock fails or answers
  something that is not the requested JSON, the narrative falls back to the plain paragraphs or to the fixed
  "summary unavailable" sentence; the report and the email are still produced. If the write itself fails, the
  email goes out without the PDF line and an error metric is emitted.
- **Renderer.** `report_renderer` is a Lambda container image: Python plus TeX Live (base, recommended, fonts), about
  0.5 GB. The template (`template/report.tex`) has placeholders; the handler replaces them in one pass with text
  escaped by `latex_escape()` (backslash, braces, `$ & # ^ _ % ~`), runs `pdflatex` with `-no-shell-escape` and a
  timeout, and writes `report.pdf` with `application/pdf`. A failure logs the error type and the last 30 lines of the
  LaTeX log, emits `PipelineErrors` for `report_renderer`, and re-raises, so the two async retries and then the
  dead-letter queue apply. Writing `report.pdf` does not trigger it again (the notification matches only `report.json`).
- **Image build.** Terraform zips the renderer folder and `backend/shared`, uploads the zip to
  `build-src/report-renderer-<hash>.zip` and starts a CodeBuild build (ARM, privileged for the Docker daemon)
  through `scripts/build-report-image.sh`, which waits for it. The image tag is the first 12 characters of the
  zip's SHA-256, so the build runs only when the sources change, and the script skips it if the tag is already in
  ECR (immutable tags, last 3 images kept). The Lambda is created after the image exists.
- **Storage.** The reports bucket is private, SSE-S3, HTTPS only. `reports/` expires after 365 days and
  `build-src/` after 30. No versioning: everything is regenerable.
- **API.** `api_reports` lists and reads `reports/` and signs the download link. It cannot write.

## Query path

| Piece | Role |
|---|---|
| Cognito user pool | Users, groups (`admin`, `viewer`), hosted login, Authorization Code + PKCE |
| API Gateway HTTP API | Routing, CORS, JWT validation, throttling, access logs |
| 7 Lambdas (`backend/functions/api/*`) | `incidents`, `stats`, `analytics`, `health`, `reports` (weekly reports and presigned PDF links), `system` (alarms, dead-letter queue and metrics for the Settings page) and `actions` (the only writer: incident status, admin group); shared helpers in `backend/shared/api_utils.py` |
| `api_cache` (DynamoDB, TTL) | Cache keyed by report, validated by the version of the data |
| Athena workgroup | Analytics SQL, `bytes_scanned_cutoff_per_query` = 1 GiB |
| `frontend/` | Static SPA (vanilla JS, no build step) |

### Cache by version

An answer is reusable as long as the data it was computed from has not changed. The "version" is
`lastIncidentAt`: the timestamp of the newest incident (one `Query` of one item per severity, four reads).

`api.is_cache_valid(cached, version, now, max_age, min_age=60)` serves the cached payload when:

- its age is below `min_age` (60 s floor, protects Athena from bursts of incidents), or
- its version equals the current version and its age is below `max_age` (analytics 6 h, stats 300 s;
  the "last N days" and "last 24 h" windows slide even without new incidents).

Why: `/stats` is polled every 10 s, and counting incidents reads the whole partition. With the cache the
steady-state cost of polling is four one-item reads.

## Infrastructure layout

```
backend/
  functions/
    pipeline/      detection, baseline_updater, soar_response, consolidator, incident_exporter, weekly_summary, compaction,
                   report_renderer (container image: Dockerfile, handler, LaTeX template)
    api/           incidents, stats, analytics, health, actions, system, reports
  shared/          api_utils.py (responses, cursor, cache rule, counts), incident_query.py (JSON/Parquet union by watermark)
  infra/           one .tf per service (api, athena, cognito, codebuild, dynamodb, ecr, glue, iam, lambda, s3, sns, ...)
frontend/          static dashboard
docs/
```

## Cost profile

Everything is pay-per-use and idle-free; the target is under USD 1 per month at portfolio volumes.

| Item | Order of magnitude |
|---|---|
| Athena | USD 5/TB scanned, 10 MB minimum per query, about USD 0.00005 per query |
| Incremental ETL (one small Lambda invocation per incident + S3 PUTs) | about USD 0.04/month for ~100 medium and ~3 critical incidents |
| Parquet compaction (one Lambda run + a few Athena queries per day) | cents per month |
| Previous design (weekly Glue job + crawler) | about USD 0.3 to 0.5/month, plus stale data |
| API Gateway, Lambda, DynamoDB on-demand, Cognito | inside or near the free tier at this volume |
| System health (`DescribeAlarms`, `GetMetricData`, `GetQueueAttributes`) | one set of calls per minute at most (60 s cache); `GetMetricData` is billed per metric requested (USD 0.01 per 1,000), so even constant polling stays at cents |
| Weekly PDF report | ECR image about 0.5 GB (about USD 0.05/month); CodeBuild only when the renderer sources change (about USD 0.03 per build); the renderer Lambda and the reports bucket are negligible at one report a week |
| Bedrock | the main variable cost; one call per incident plus one weekly summary |

Guard rails: Athena per-query scan cutoff (1 GiB), API throttling (10 rps, burst 20), cache floor of 60 s,
18 CloudWatch alarms (API 5XX/4XX, Lambda errors, pipeline errors, compaction, PDF renderer, dead-letter queue) and an AWS Budget, all emailing `alert_email`.

Failure handling of the pipeline:

- **Caught errors are counted.** The detector, baseline updater, consolidator, exporter and SOAR handlers catch
  their own errors on purpose (re-raising would make Lambda retry and add the same score twice). Each one prints
  a CloudWatch Embedded Metric Format line (`SIEMLite/PipelineErrors`, dimension `Function`), and one alarm per
  function fires on the first error in 5 minutes.
- **One dead-letter queue** (`<prefix>-pipeline-dlq`, SQS-managed encryption, 14 days) collects what still fails after
  the retries: EventBridge targets (3 retries, 1 hour), asynchronous Lambda invocations (2 retries; none for detection, because a retry after a timeout could add the same score twice) and the two
  DynamoDB stream mappings (3 retries, failing batches are split to isolate the bad record). Stream failures
  store the record's position (metadata), not its content; the record is read back from the table. An alarm fires
  when the queue is not empty.
- **Logs.** Each function writes to `/siem-lite/<prefix>/<function>`, a log group managed by Terraform with
  `log_retention_days` (default 30).
