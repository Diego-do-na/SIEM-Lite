# Testing

## Validation status

State on 2026-12-06. Releases 1.1 and 1.2 were deployed to the owner's AWS account in us-west-2 on 2026-12-05:
`terraform apply` and the CodeBuild image build succeeded, the dashboard sections (Incidents with status, Settings,
Reports) load, and the weekly report script produced a report. The checks in the last column have not been run
end to end on AWS yet; the manual steps for each are in [Against real AWS](#against-real-aws) and the sections after it.
Update the last column as they are done.

| Feature | Unit tests | Deployed | Validated on AWS |
|---|---|---|---|
| Detection and SOAR (StopLogging, DeleteTrail, denied calls) | Yes | Yes | Yes, 2026-10-25 (see the end of this page) |
| Pipeline resilience (error metric, alarms, dead-letter queue) | Yes | Yes, 2026-12-05 | Pending: alarm and dead-letter queue failure paths |
| Parquet compaction and watermark | Yes | Yes, 2026-12-05 | Partly, 2026-12-06: the Athena reports over 90 days answer through the new query (JSON side, nothing compacted yet). Backfill and the scan comparison pending |
| Per-user aggregate score and IP-rotation correlation | Yes | Yes, 2026-12-05 | Pending: real attacks from two IPs |
| Sequence rules and diversity bonus | Yes | Yes, 2026-12-05 | Pending: a real security group change |
| Incident status workflow | Yes | Yes, 2026-12-05 | Yes, 2026-12-06: an incident was closed from the dashboard; the list filter and the history show it. The author showed as the Cognito id, fixed to show the e-mail |
| System health (Settings) | Yes | Yes, 2026-12-05 | Partly, 2026-12-06: dead-letter queue (0), errors in 24 h and the Parquet card read real data; the Alarms card was "Unavailable" (DescribeAlarms denied with alarm ARNs; fixed with `*`). Forced-alarm checks pending |
| Weekly PDF report | Yes | Yes, 2026-12-05 | Yes, 2026-12-06: report for 2026-11-30 – 2026-12-06 rendered, listed and opened in the dashboard (empty week, no Bedrock call). A week with incidents is pending |
| Smoke test (`scripts/smoke-test.sh`) after 1.2 | Not applicable | Not applicable | Pending |

## Automated (CI)

- `terraform validate` (job "Terraform validate")
- Checkov over `backend/infra` (job "Checkov"): no failed checks; skips are documented

Both are required status checks on `main`; a PR with a failing check cannot be merged (verified with a
deliberately failing PR).

## Lambda logic (local, moto)

Unit tests in `backend/tests/` (pytest, moto, no AWS account needed, fake credentials):

```bash
pip install pytest 'moto[cognitoidp]' boto3
cd backend && python -m pytest tests
```

They cover the detection Lambda (per-IP and aggregate scores, `sourceIPs`, same increment on both items, Rule 3
off keeps the per-IP numbers, one SNS alert per severity rank, SOAR invoked for every critical event even when the
alert is deduplicated; each sequence rule fires once, order matters, diversity tiers, a second evaluation of the
same snapshot adds nothing, no bonus on per-IP items, bonuses never call SOAR) and the consolidator (an aggregate
item with one IP and no bonus is skipped, with two IPs it writes a `MULTIPLE` incident, with one IP and bonuses a
`sequence` incident; Bedrock is replaced by a stub). They are not run in CI yet.

`test_api_actions.py` covers the status endpoint: an admin changes the status and the history grows; a viewer
gets 403 and nothing is written; groups claim as a list and as strings (`[admin viewer]`, `admin,viewer`,
quoted); `superadmin` does not match; bad status, unknown field, bad note and bad body give 400; a missing
incident gives 404 and creates nothing; the detail and list return `status` (default `open`) and the `status`
filter works.

The weekly PDF report has three more files:

- `test_weekly_report.py` (weekly summary, Athena and Bedrock stubbed, S3 and SNS from moto): `report.json` has the
  agreed shape and the right window dates; Bedrock JSON is parsed, also when wrapped in a code fence; plain
  paragraphs are split when the model ignores the format; markdown is stripped; a Bedrock failure still writes the
  report and sends the email; a week with no incidents writes an empty report without calling Bedrock; a failed
  write does not stop the email; the email keeps its subject and ends with the PDF line.
- `test_api_reports.py`: list (newest first, summary and `hasPdf`, foreign keys ignored, 52 cap, only the 12 newest
  read, 60 s cache), detail (report plus a presigned URL with SigV4, 300 s and the attachment filename; no link without
  a PDF; 404), and strict date validation (400).
- `test_report_renderer.py`: `latex_escape()` cases, placeholder substitution (no placeholder left, no injection
  from report text, a placeholder written inside the data stays text), only `reports/<date>/report.json` events
  are rendered, failures are re-raised, and the PDF is written next to the JSON as `application/pdf` (the compiler
  is replaced). One more test compiles the template with the real `pdflatex`; it is skipped where `pdflatex` is not
  installed (it is not needed to run the rest).

Earlier, the API functions were also exercised by hand against moto, covering:

- keyset pagination over 30 incidents in 5 pages, including ties on the same second across severities
- severity, date range, `ip`, `user`, `technique` filters and invalid input (400)
- detail lookup (found / not found)
- cache behavior: served inside the 60 s floor, served on same version, recomputed on new version or
  after `max_age`
- error path: 500 with `requestId`, no internals in the body

Unit tests of the Parquet compaction live in `backend/tests` (`pip install pytest 'moto[cognitoidp]' boto3`, then
`cd backend && python -m pytest tests`). They cover the JSON/Parquet range builder (no watermark, range before,
after and straddling the watermark, empty branches, a literal `day` in every branch of the four reports) and the
compaction day iteration and watermark rules (resume, first run, failed and timed-out days, early stop, backfill
that never moves the watermark backwards or over a gap, no `ttl` on the item). Athena is stubbed and S3 and
DynamoDB are moto.

## Against real AWS

Automated with `scripts/smoke-test.sh` (auth, status codes, input validation) and
`scripts/seed-incidents.sh` (synthetic incidents through the stream, exporter, Athena and dashboard).
Checklist:

1. `terraform apply`; outputs present.
2. `GET /health` returns 200 without a token; any other route returns 401.
3. Token from Cognito (CLI or hosted login) → `/incidents`, `/stats`, `/analytics/*` return 200.
4. Insert a synthetic incident into `incident_reports` → raw and processed objects appear → Athena returns
   the row → `lastIncidentAt` changes → the dashboard feed and charts refresh.
5. Bad input: `severity=foo`, `limit=9999`, `days=5`, forged `cursor` → 400.
6. Throttling: burst above 20 requests → some 429.
7. Parquet compaction:
   1. After `terraform apply`, run `scripts/seed-incidents.sh`, then `scripts/compact-backfill.sh` and check the
      response (`watermark` = yesterday) and that `s3://<processed>/parquet/day=.../` has `.snappy.parquet` objects.
   2. In the `api_cache` table the item `compaction#watermark` exists and has no `ttl` attribute.
   3. Run `scripts/compact-backfill.sh` again: no change in the object count per day (idempotent).
   4. `GET /analytics/severity-trend?days=30` returns the same numbers before and after the backfill (bypass
      the cache by waiting for the 60 s floor and inserting an incident).
   5. `scripts/measure-athena-scan.sh <from> <to>` over compacted days; record `DataScannedInBytes` and engine
      time for both tables in your notes (do not expect a large gain at seed volume).
   6. Invoke the weekly summary Lambda and check the report still arrives, as plain text.
   7. Trigger the schedule manually (invoke `<prefix>-compaction` with `{}`) and check the alarm stays quiet.
8. Incident status (1.2; the handler logic is covered by the moto tests above):
   1. As admin, open an incident in the dashboard, press Acknowledge with a note, then Close, then Reopen. The
      badge and the history update after each press; reload the page and they are still there. In the
      Incidents list the Status column shows it, and the Status filter finds it.
   2. Sign in as a user in the `viewer` group: the incident page shows the status and the history but no
      buttons.
   3. From the command line, with the viewer's access token:
      `curl -i -X POST "$API/incidents/HIGH/<timestamp>/status" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"status":"closed"}'`
      returns 403. With no token it returns 401. With the admin's token and `{"status":"closed","severity":"LOW"}`
      it returns 400, and with a timestamp that does not exist it returns 404.
   4. In the DynamoDB console, check that the item has `status`, `statusUpdatedAt`, `statusUpdatedBy` and
      `statusHistory`, and that its other attributes did not change. Check in the browser's network tab that the
      preflight (`OPTIONS`) of the POST succeeds.
   5. Check that the Athena reports are unaffected: the exporter ignores the `MODIFY` stream record.
9. System health (1.2; the handler logic is covered by the moto tests above):
   1. Open Settings in the dashboard as admin and as viewer: the three cards load (Alarms, Pipeline, Analytics). With all
      alarms OK it says "All N alarms OK".
   2. `curl -i "$API/system/health" -H "Authorization: Bearer $TOKEN"` returns 200 with the five fields; without a
      token it returns 401.
   3. Force an alarm: `aws cloudwatch set-alarm-state --alarm-name <prefix>-api-5xx --state-value ALARM --state-reason test`.
      Within a minute (the answer is cached for 60 s) Settings shows it in red with the reason; it returns to OK by itself
      at the next evaluation.
   4. Send a message to the pipeline queue (`aws sqs send-message --queue-url <dlq url> --message-body test`): the
      Pipeline card shows 1 message in red. Purge the queue afterwards (`aws sqs purge-queue`).
   5. Print a pipeline error with the shared helper, or invoke a function with a payload that makes it catch an
      error: `Errors in the last 24 hours` shows the count for that function.
   6. Check the Analytics card: `Parquet compacted through` is yesterday and `Days behind` is 0 after the daily job.
   7. In the Lambda logs of `<prefix>-api-system`, break one permission in a test (for example detach the SQS statement)
      and check that only the Pipeline card shows "Unavailable" and the log line has the error type but no ARN.
10. Weekly PDF report (the handlers and the template are covered by the tests above):
   1. First `terraform apply`: the output shows the CodeBuild build running (about 5 to 10 minutes) and ends when it
      succeeds. `aws ecr describe-images --repository-name <prefix>-report-renderer` lists one image whose tag is
      12 hex characters. Run `terraform apply` again: no build starts (the script says the image is already in ECR).
   2. From `backend/infra`, run `../../scripts/run-weekly-report.sh`. It prints the key of `report.pdf` (usually within
      a minute; the first invocation of the image is the slowest). `aws s3 ls s3://<reports bucket>/reports/ --recursive`
      shows `report.json` and `report.pdf` under the same date.
   3. Download the PDF (`aws s3 cp`) and check it: A4, the period and generated date, five KPI figures, the three
      narrative sections, the two tables, and the footer text. No text should be cut off or show raw `\` or `$`.
   4. The weekly email arrives as plain text, with the same subject as before and a last line "PDF report: available in
      the dashboard under Reports (<date>)."
   5. Dashboard, Reports page: the week is listed with its totals and a PDF badge; open it, read the sections, press
      Download PDF: the browser downloads `siem-lite-weekly-<date>.pdf`. Press it again later than 5 minutes after
      loading the page: it still works, because the link is requested on every press. A copy of an old link
      stops working after 5 minutes (HTTP 403).
   6. API: with a token, `GET /reports` returns the item; `GET /reports/2026-13-01` returns 400; `GET /reports/2001-01-01`
      returns 404; without a token, 401.
   7. Failure path: temporarily upload a `reports/2001-01-07/report.json` that is not valid JSON. The renderer fails,
      retries twice, then the message lands in the dead-letter queue and the `<prefix>-report-renderer-errors` alarm
      fires (the CloudWatch log has the error type and the last lines of the LaTeX log, no report content beyond
      that). Delete the test object afterwards.
   8. CSP: in the browser console, pressing Download PDF shows no Content Security Policy error (it is a navigation
      to an attachment, not a fetch).
11. `terraform destroy` (the `processed` bucket is not force-destroyed: empty `parquet/` and `incidents/` first).

### IP rotation and alert dedupe

In a test account, with a test IAM user, from two different networks (for example home and a phone hotspot or
VPN):

1. From network A run `aws cloudtrail stop-logging --name <trail>`; from network B run
   `aws kms disable-key --key-id <key>`.
2. Expect two emails at most: one High, then one Critical (the aggregate reached 800), not one per event. The
   Critical email says "Source IPs seen in the window: 2". SOAR must restore logging and the key (check
   `IsLogging` and the key state).
3. Repeat `stop-logging` again within 15 minutes: no new email, but logging is restored again.
4. In the tracker table, items `(user, <ipA>)`, `(user, <ipB>)` have 400 each and `(user, ALL)` has 800,
   `sourceIPs` with both IPs and `alertedRank` 4.
5. About 15 minutes after the last event: two per-IP incidents and one correlated incident
   (`MULTIPLE`, "Correlated: same user from 2 IPs") in the dashboard. With a single IP only the per-IP incident
   appears.
6. `scripts/seed-incidents.sh` also inserts one correlated incident for the dashboard and exporter.

### Sequence rules

In a test account, with a test IAM user that may create security groups, in a throwaway VPC (nothing is attached
to the group, so nothing is really exposed):

1. `aws ec2 create-security-group --group-name siem-seq-test --description test --vpc-id <vpc>`
2. Within 15 minutes: `aws ec2 authorize-security-group-ingress --group-id <sg> --protocol tcp --port 22 --cidr 0.0.0.0/0`
3. In the tracker table, item `(user, ALL)` has `bonuses = {sg-open-ingress: 200}`, `firedSequences` with that rule
   and `globalCounts` 200 (Medium: no email, no SOAR). Repeat step 2: nothing is added again. The per-IP item
   has no `bonuses`.
4. Add a few denied calls (for example `aws iam list-users` with a user that may not call it) and repeat
   a security-group change: `recon-then-change` (+150) and diversity (+60 at 3 different actions) appear in
   `bonuses`; when the total crosses 400 an alert email arrives and names the rules.
5. About 15 minutes after the last event: a `sequence` incident with the bonus lines in "How the score was built"
   and "Sequence detected: Security group created, then opened", next to the per-IP incident.
6. Clean up: `aws ec2 revoke-security-group-ingress --group-id <sg> --protocol tcp --port 22 --cidr 0.0.0.0/0`
   and `aws ec2 delete-security-group --group-id <sg>` (these two are recorded but add no score).

No new recurring cost: the bonuses are extra writes on an item that already exists (a few per window).

## Detection and response, validated on real AWS (us-west-2, 25 Oct 2026)

Real API calls from the `admin01` user against the deployed stack, not synthetic events. Each test goes
through EventBridge → detection Lambda → DynamoDB tracker → SNS → SOAR (when critical) → consolidated
incident in the dashboard.

| Test | Action | Result |
|---|---|---|
| StopLogging | `aws cloudtrail stop-logging` | Detected as critical, SNS alert sent, SOAR restarted logging about 2 s after detection. |
| AccessDenied burst | Repeated denied calls (S3/IAM/STS) from one user and IP | Score accumulated per user + IP and crossed the HIGH and CRITICAL thresholds. |
| DeleteTrail | `aws cloudtrail delete-trail` | SOAR recreated the trail from AWS Config history and verified it in about 1-2 min. Only the trail tags were lost. |
| Consolidation | TTL expiry of the tracker item (15 min) | One incident per user + IP, shown in the dashboard as Critical, score 840, T1110 + T1562.008, Mitigated. |

Findings:

- **Bug found and fixed.** The detector crashed on events with `requestParameters: null` (typical of denied
  calls). Fix: `event['detail'].get('requestParameters') or {}`. The failure was silent, which is why the
  1.1 list included surfacing detector errors, now done: a caught error emits the `SIEMLite/PipelineErrors`
  metric, which has an alarm.
- **Duplicate alerts.** An alert is sent for every event at HIGH or above, so one burst produces several
  emails. Fixed in 1.1: one alert per severity level and window (see IP rotation and alert dedupe above).
- **Scores depend on arrival.** A burst of N calls may be scored in partial batches, so intermediate
  scores differ from the final one. The final consolidated score is the reference.
- **Dashboard hosting.** After `terraform apply` the dashboard works from the CloudFront URL: login through
  Cognito, API calls pass CORS.
