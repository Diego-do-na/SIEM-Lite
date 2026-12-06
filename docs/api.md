# API reference

Base URL: `terraform output api_url` (API Gateway HTTP API, `$default` stage). All responses are JSON.
Everything except `/health` requires `Authorization: Bearer <access token>` issued by the Cognito user
pool (the **access** token, not the ID token).

| Method | Path | Auth | Lambda |
|---|---|---|---|
| GET | `/health` | none | `api_health` |
| GET | `/incidents` | JWT | `api_incidents` |
| GET | `/incidents/{severity}/{timestamp}` | JWT | `api_incidents` |
| GET | `/stats` | JWT | `api_stats` |
| GET | `/analytics/{report}` | JWT | `api_analytics` |
| POST | `/incidents/{severity}/{timestamp}/status` | JWT + `admin` group | `api_actions` |
| GET | `/system/health` | JWT (any group) | `api_system` |
| GET | `/reports` | JWT (any group) | `api_reports` |
| GET | `/reports/{date}` | JWT (any group) | `api_reports` |

`POST .../status` is the only write in the API. The token proves who you are; the `admin` group is checked
inside the Lambda.

CORS: allowed origins are `var.dashboard_origins`; methods `GET, POST, OPTIONS`; headers `authorization,
content-type`. The Lambdas do not emit CORS headers, API Gateway does.

## Errors

```json
{ "error": "'severity' must be one of CRITICAL, HIGH, MEDIUM, LOW" }
```

| Code | Meaning |
|---|---|
| 400 | Invalid input (whitelist/range/length validation failed) |
| 401 | Missing, expired or invalid token (returned by API Gateway before any Lambda runs) |
| 403 | Valid token but not in the `admin` group (write routes only) |
| 404 | Unknown route, unknown report or incident not found |
| 429 | Throttled (10 rps, burst 20) |
| 500 | Unexpected error. Body contains `requestId`; the stack trace is only in CloudWatch |
| 504 | Analytics query did not finish within the function timeout; retry |

## `GET /health`

```json
{ "status": "ok", "time": 1760000000 }
```

## `GET /incidents`

Incidents newest-first across all severities (merged), keyset-paginated.

| Query param | Type | Notes |
|---|---|---|
| `severity` | `CRITICAL\|HIGH\|MEDIUM\|LOW` | optional, case-insensitive |
| `limit` | int 1..100 | default 50 |
| `from`, `to` | epoch seconds | inclusive window on `timestamp` |
| `ip` | text ≤ 64 | prefix match on `sourceIPAddress` |
| `user` | text ≤ 64 | substring match on `userIdentity` |
| `technique` | text ≤ 64 | exact MITRE technique id in `mitreTechniques` |
| `status` | `open\|acknowledged\|closed` | optional, case-insensitive. `open` also matches incidents that never had a status |
| `cursor` | opaque | the `nextCursor` of the previous page |

```json
{
  "items": [
    {
      "incidentId": "…", "severity": "HIGH", "timestamp": 1760000000, "globalScore": 140,
      "sourceIPAddress": "203.0.113.7", "userIdentity": "arn:aws:iam::…:user/admin01",
      "mitreTechniques": ["T1562.008"], "duration": 420, "awsRegion": "us-west-2", "responseTaken": true,
      "status": "open"
    }
  ],
  "nextCursor": "eyJ0IjoxNzYw…"
}
```

`awsRegion` is the region where most of the calls of the incident were made (`null` for incidents stored before the region was kept).
`nextCursor` is `null` on the last page. The list leaves out the Bedrock narrative and per-action detail;
fetch those from the detail route.

A correlated incident (the same user from two or more IPs) has `sourceIPAddress: "MULTIPLE"`, `correlation: "ip-rotation"` and `sourceIPs` (sorted list of the addresses); other incidents do not have the last two fields.

An incident built from the aggregate item with a fired sequence or diversity rule (detail route) also has `firedSequences` (sorted list of rule ids), `bonuses` (`{rule id: points}`) and bonus lines in `actionScores` (`sequence:<id>`, `diversity:<id>`). With a single IP its `correlation` is `sequence` and `sourceIPAddress` is that IP; with several IPs `correlation` stays `ip-rotation`.

Pagination notes:

- The cursor encodes `{t: timestamp, s: severity index}`. Ties on the same second are ordered by severity,
  so no item is repeated or skipped between pages.
- `ip`, `user`, `technique` and `status` are applied as `FilterExpression` (no secondary index). A search that has to
  read more than 50 pages of the table fails with 400 (`narrow the date range`). For larger volumes the
  search moves to Athena (future work).

## `GET /incidents/{severity}/{timestamp}`

Full item: score breakdown, MITRE mapping, `defensiveActions`, Bedrock `insights`, `status` (`open` when the
incident has none) and `statusHistory` (`[]` when empty), plus `statusUpdatedAt` / `statusUpdatedBy` once the
status was changed. `404` if it does not exist.

## `POST /incidents/{severity}/{timestamp}/status`

Changes the workflow status of one incident. Admin group only.

```bash
curl -X POST "$API/incidents/HIGH/1760000000/status" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"status": "acknowledged", "note": "Checking with the owner of the key"}'
```

| Body field | Type | Notes |
|---|---|---|
| `status` | `open\|acknowledged\|closed` | required |
| `note` | text ≤ 500 | optional, trimmed |

Any other field is rejected (400), and so is a body larger than 4 KiB or one that is not a JSON object.
Any transition is allowed (for example `closed` back to `open`: reopen).

Response `200` with the new state:

```json
{
  "status": "acknowledged", "statusUpdatedAt": 1760000500, "statusUpdatedBy": "<caller>",
  "statusHistory": [ { "status": "acknowledged", "at": 1760000500, "by": "<caller>", "note": "Checking with the owner of the key" } ]
}
```

`by` is the e-mail claim when the token has one, otherwise the Cognito username, otherwise the `sub`. The
dashboard sends the access token, which carries the username (an opaque id) and not the e-mail.

| Code | When |
|---|---|
| 400 | bad `severity` / `timestamp`, bad JSON, unknown field, bad `status`, `note` too long |
| 403 | caller is not in the `admin` group (checked before anything else, so a viewer learns nothing about the incident) |
| 404 | the incident does not exist (nothing is created) |

The update writes only `status`, `statusUpdatedAt`, `statusUpdatedBy` and `statusHistory` (append). The
history is part of the incident item and is never trimmed. Each entry is about 150 bytes plus the note, so the
400 KB item limit is far away in practice.

## `GET /stats`

```json
{
  "generatedAt": 1760000000,
  "lastIncidentAt": 1759999000,
  "cached": true,
  "windows": {
    "24h": { "CRITICAL": 0, "HIGH": 2, "MEDIUM": 5, "LOW": 9, "total": 16 },
    "7d":  { "…": 0 },
    "all": { "…": 0 }
  }
}
```

`lastIncidentAt` is the cache version and the signal the dashboard polls: when it changes, something new
arrived. It is `null` when there are no incidents.

## `GET /system/health`

State of the stack itself, for the Settings page. Any signed-in user (viewer or admin) can read it.

```json
{
  "alarms": {
    "counts": { "OK": 13, "ALARM": 1, "INSUFFICIENT_DATA": 0 },
    "alarms": [
      { "name": "siem-lite-dev-incident-exporter-pipeline-errors", "state": "ALARM", "reason": "Threshold Crossed: …", "updatedAt": 1760000000 }
    ]
  },
  "dlq": { "messages": 0 },
  "pipelineErrors24h": { "detection": 0, "baseline_updater": 0, "incident_consolidator": 0, "incident_exporter": 2, "soar_response": 0 },
  "compaction": { "watermark": "2026-12-04", "daysBehind": 1 },
  "generatedAt": 1760000100,
  "cached": false
}
```

- `alarms`: the CloudWatch alarms whose name starts with `<prefix>-`, firing ones first. `reason` is cut at 200
  characters; `updatedAt` is when the state last changed (epoch seconds).
- `dlq.messages`: `ApproximateNumberOfMessages` of the pipeline dead-letter queue. The age of the oldest
  message is not returned: it only exists as a CloudWatch metric and would need one more call.
- `pipelineErrors24h`: sum of `SIEMLite/PipelineErrors` per `Function` over the last 24 hours (one `GetMetricData` call).
- `compaction`: `watermark` is the last day copied to Parquet (`null` if the job never ran); `daysBehind` is the
  number of days between it and yesterday (UTC), `0` when up to date.
- Each section is independent: if one AWS call fails, that section is `{ "error": "unavailable" }` and the rest is
  still returned (the error type is logged, nothing else).
- The full answer is cached for 60 seconds in the `api_cache` table (`cached: true` when served from it). An answer
  with a section in error is not cached.

## `GET /analytics/{report}`

`report` ∈ `top-ips`, `mitre-techniques`, `severity-trend`, `score-distribution`.
`days` ∈ `7, 30, 90` (default 30).

```json
{ "report": "top-ips", "days": 30, "generatedAt": 1760000000, "version": 1759999000, "cached": false,
  "data": [ { "ip": "203.0.113.7", "incidents": 4, "maxScore": 180 } ] }
```

| Report | `data` item |
|---|---|
| `top-ips` | `{ip, incidents, maxScore}` (top 10) |
| `mitre-techniques` | `{technique, incidents}` (top 10) |
| `severity-trend` | `{day, CRITICAL, HIGH, MEDIUM, LOW}` |
| `score-distribution` | `{bucket: "100-199", incidents}` |

The SQL is fixed per report. The only interpolated value is `since`, an integer computed in the Lambda;
nothing from the request reaches the query text.

## `GET /reports`

The weekly reports, newest first, at most 52. Each report is a folder `reports/<date>/` in the reports bucket, where
`<date>` is the last day of the 7-day window (UTC). A date is listed once its `report.json` exists. Cached for
60 seconds in `api_cache` (key `reports#list`), so a new PDF can take up to a minute to show as ready.

```json
{ "generatedAt": 1773126000, "cached": false,
  "items": [ { "date": "2026-03-10", "hasPdf": true, "periodStart": "2026-03-04", "periodEnd": "2026-03-10",
               "total": 7, "bySeverity": { "CRITICAL": 0, "HIGH": 2, "MEDIUM": 1, "LOW": 4 } } ] }
```

`hasPdf` is `false` while the renderer has not written `report.pdf` yet. `total` and `bySeverity` are read from
`report.json` for the 12 newest reports only; older items carry the date, `hasPdf` and a `periodStart` derived from
the date.

## `GET /reports/{date}`

`date` must be a real calendar day written `YYYY-MM-DD`; anything else is a 400 (the value ends up in an S3 key).
Returns the content of `report.json` plus `date`, `hasPdf` and, when the PDF exists, `pdfUrl`: a presigned
`GET` URL valid for 300 seconds, served with `Content-Disposition: attachment; filename="siem-lite-weekly-<date>.pdf"`.
The URL is signed with SigV4 against the regional S3 endpoint. The dashboard asks for it when the button is pressed.

```json
{ "version": 1, "periodStart": "2026-03-04", "periodEnd": "2026-03-10", "generatedAt": "2026-03-10T07:00:03Z",
  "total": 7, "bySeverity": { "CRITICAL": 0, "HIGH": 2, "MEDIUM": 1, "LOW": 4 },
  "topIps": [ { "ip": "203.0.113.9", "count": 3 } ],
  "topTechniques": [ { "id": "T1485", "name": "Data Destruction", "count": 2 } ],
  "narrative": { "overview": "...", "patterns": "...", "recommendation": "..." },
  "model": "us.anthropic.claude-sonnet-4-6",
  "date": "2026-03-10", "hasPdf": true, "pdfUrl": "https://...amazonaws.com/reports/2026-03-10/report.pdf?X-Amz-..." }
```

| Code | When |
|---|---|
| 400 | `date` is not a valid `YYYY-MM-DD` day |
| 404 | there is no `report.json` for that date |

The role of `api_reports` can read only `reports/*` of the reports bucket (and list with that prefix), so the link
cannot be used to read anything else. Anyone holding a link can download that PDF until it expires, so treat it
like a password for 5 minutes.
