# Roadmap

## 1.0 (current)

Detection, scoring, SOAR-lite, Bedrock triage, incremental analytics, read-only API with Cognito, static
dashboard, Terraform + CI (validate, Checkov, protected `main`).

The dashboard UI is built (overview, incident pages, entities with a page for each IP and user and a region map,
analytics with ATT&CK coverage, response page, search, session handling). It is hosted on private S3 + CloudFront
and was validated against the real API in us-west-2, together with the detection and response paths
(see [testing](testing.md)).

Parquet compaction is done (after the 1.0 release): a daily Lambda compacts finished days into Parquet with a
watermark, the analytics reports and the weekly summary read Parquet up to the watermark and JSON after it, and
`scripts/compact-backfill.sh` backfills existing data (see [decisions](decisions.md), item 15). Its gain at current
volume is still to be measured on AWS with `scripts/measure-athena-scan.sh`.

Remaining before tagging 1.0: rotate the `admin01` access key (`scripts/rotate-admin-key.sh`), screenshots in the
README, and the `v1.0` tag.

## 1.1: hardening and depth

- ~~MFA for Cognito (TOTP).~~ Done: `cognito_mfa` variable (off by default).
- ~~Surface detector errors.~~ Done: `SIEMLite/PipelineErrors` metric and alarms.
- ~~Score resilient to IP rotation.~~ Done: per-user aggregate item, one alert per severity level and window, and a
  correlated incident when two or more IPs took part (decision 17). To be validated on AWS.
- AWS WAF (rate-based rules) on CloudFront / API Gateway.
- Customer-managed KMS keys: S3 buckets, API log group, Lambda log groups, DynamoDB, Lambda environment; S3 access
  logging. Removes the matching Checkov skips.
- ~~Lambda dead-letter queues.~~ Done: one pipeline DLQ with retry limits and an alarm.
- Rotate the long-lived IAM key used for administration; prefer SSO/role-based access.
- Manual SOAR re-run from the dashboard (admin group only), on top of the write path built in 1.2.
- Search through Athena when `FilterExpression` stops being viable.
- Atomic counters (updated from the stream) for `/stats` if the table grows.
- ~~Log-group retention for all Lambdas.~~ Done: Terraform-managed log groups, `log_retention_days`.
- A longer range for the Athena reports (`ALLOWED_DAYS` is 7/30/90, so "Total" in the dashboard is exact only for
  severity counts; check S3 retention first, then raise `API_MAX_DAYS` in `frontend/js/data.js`).
- Recovery tag (SOAR v2): a resource tagged for recovery gets its configuration saved and can be rebuilt after
  deletion or alteration. Open design questions: tag convention, resource types of the first version, when the
  snapshot is taken (on tagging or periodically), and what to do when the rebuilt resource differs from the original.
  The dashboard's Response page already previews it.

## 1.2: detection depth and product

Done:

- Weekly PDF reports: Bedrock writes the narrative as JSON, the weekly summary stores `report.json` in a reports
  bucket, a container-image Lambda (TeX Live, image built by CodeBuild) compiles a LaTeX template into `report.pdf`,
  and the dashboard's Reports page lists the weeks and downloads the PDF through presigned URLs (decision 20).
  The email stays plain text. To be validated on AWS.
- Sequence rules (`sg-open-ingress`, `defense-evasion-chain`, `recon-then-change`) and the action diversity
  bonus on the per-user aggregate item, bounded and once per window, shown in the incident score breakdown
  (decision 18). To be validated on AWS.

- Incident status workflow (decision 19): `POST /incidents/{severity}/{timestamp}/status` (open, acknowledged or
  closed, admin group only, optional note), served by its own function (`api_actions`) whose role can only run
  `UpdateItem` on the incidents table. The audit trail lives in the incident item (`statusHistory`); the incident
  list shows a status column and filters by status (`GET /incidents?status=`); the incident page shows the status
  and its history, and admins get Acknowledge / Close / Reopen buttons. Not changed on purpose: the analytics
  export and the API cache. Handler tests with moto in `backend/tests/`. To be validated on AWS: the route, the
  role and CORS (see [testing](testing.md)).

- System health page in Settings: `GET /system/health` (CloudWatch alarms, dead-letter queue size, `PipelineErrors`
  per function over 24 hours, Parquet compaction lag), any signed-in user, 60 s cache, served by its own function
  (`api_system`). The "Preview only" placeholder and the disabled admin buttons are gone: the status of an incident
  is changed from its own page. Handler tests with moto. To be validated on AWS: IAM, route and the numbers (see
  [testing](testing.md)). Decision 21.

To be defined after 1.1; candidates: more sequence chains, multi-account ingestion, notification channels beyond email, tunable
detection rules from the UI, per-user baselines dashboard.
