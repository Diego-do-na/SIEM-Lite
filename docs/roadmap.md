# Roadmap

The project is parked after 1.0, 1.1 and 1.2. This page lists what each release delivered and, at the end, the
work that is possible but not scheduled. What is still not validated end to end on AWS is tracked in the
[validation status table](testing.md#validation-status), not here.

## 1.0 (released)

Detection, scoring, SOAR-lite, Bedrock triage, incremental analytics, read-only API with Cognito, static
dashboard, Terraform + CI (validate, Checkov, protected `main`).

The dashboard UI is built (overview, incident pages, entities with a page for each IP and user and a region map,
analytics with ATT&CK coverage, response page, search, session handling). It is hosted on private S3 + CloudFront
and was validated against the real API in us-west-2, together with the detection and response paths
(see [testing](testing.md)).

## 1.1: hardening and depth (released, deployed 2026-12-05)

- Done: MFA for Cognito (TOTP), the `cognito_mfa` variable (off by default).
- Done: surface detector errors with the `SIEMLite/PipelineErrors` metric and alarms.
- Done: score resilient to IP rotation. A per-user aggregate item, one alert per severity level and window, and a
  correlated incident when two or more IPs took part (decision 17).
- Done: Lambda dead-letter queue. One pipeline queue with retry limits and an alarm.
- Done: log-group retention for all Lambdas (Terraform-managed log groups, `log_retention_days`).
- Done: daily Parquet compaction with a watermark. A daily Lambda compacts finished days into Parquet, the analytics
  reports and the weekly summary read Parquet up to the watermark and JSON after it, and
  `scripts/compact-backfill.sh` backfills existing data (decision 16). `scripts/measure-athena-scan.sh` compares
  what Athena scans on both tables.

## 1.2: detection depth and product (released, deployed 2026-12-05)

- Done: weekly PDF reports. Bedrock writes the narrative as JSON, the weekly summary stores `report.json` in a
  reports bucket, a container-image Lambda (TeX Live, image built by CodeBuild) compiles a LaTeX template into
  `report.pdf`, and the dashboard's Reports page lists the weeks and downloads the PDF through presigned URLs
  (decision 20). The email stays plain text.
- Done: sequence rules (`sg-open-ingress`, `defense-evasion-chain`, `recon-then-change`) and the action diversity
  bonus on the per-user aggregate item, bounded and once per window, shown in the incident score breakdown
  (decision 18).
- Done: incident status workflow (decision 19). `POST /incidents/{severity}/{timestamp}/status` (open, acknowledged
  or closed, admin group only, optional note), served by its own function (`api_actions`) whose role can only run
  `UpdateItem` on the incidents table. The audit trail lives in the incident item (`statusHistory`); the incident
  list shows a status column and filters by status (`GET /incidents?status=`); the incident page shows the status
  and its history, and admins get Acknowledge / Close / Reopen buttons. The analytics export and the API cache are
  not changed on purpose.
- Done: System health page in Settings. `GET /system/health` (CloudWatch alarms, dead-letter queue size,
  `PipelineErrors` per function over 24 hours, Parquet compaction lag), any signed-in user, 60 s cache, served by
  its own function (`api_system`) (decision 21).

## Future work (not scheduled)

Nothing here has a date. The first item is the one with the most value for the project's purpose.

1. **Stratus Red Team coverage table (top priority).** Run the attack techniques of Stratus Red Team against a test
   account and publish a table, technique by technique: detected or not, the score it reached, and the response
   (if any). It turns "what it detects" from a list of rules into measured coverage, and shows the gaps.
2. **Remote Terraform state and a GitHub Actions deploy with OIDC.** State in a remote backend instead of a local
   file, and a deploy workflow that assumes a role through GitHub's OIDC provider, with no stored AWS keys.
3. **Replace the long-lived IAM access key with SSO or roles.** The key used to administer the test account should
   not exist in a real environment.
4. **Multi-account / AWS Organizations ingestion.**
   - Design note: an organization trail delivers the events of all member accounts into the central account, where
     the existing pipeline runs.
   - Open question: should SOAR act in member accounts? That needs a cross-account role in every member account,
     which widens the blast radius of the response function. Decide before building anything.
5. **AWS WAF and customer-managed KMS keys.** Left out on purpose to keep the idle cost under USD 1 a month. KMS
   would cover the S3 buckets, DynamoDB, the Lambda environment and the log groups, and remove the matching Checkov
   skips; S3 access logging goes with it.
6. **Rule 2 on more services.** Denied-access detection covers S3, IAM, EC2, KMS and STS only.
7. **GuardDuty as a source.** Feed its findings into the same scoring and incident flow.
8. **ML anomaly detection, only with real accumulated data.** There is no labeled attacker traffic to train or
   validate against today.
9. **Unify log group naming.** The pipeline functions use underscores and the API functions use hyphens.
10. **Delete the old `/aws/lambda/*` log groups** left from before 1.1, when the log groups became Terraform-managed.

Smaller candidates carried over from earlier plans:

- Manual SOAR re-run from the dashboard (admin group only), on top of the write path built in 1.2.
- Recovery tag (SOAR v2): a resource tagged for recovery gets its configuration saved and can be rebuilt after
  deletion or alteration. Open design questions: tag convention, resource types of the first version, when the
  snapshot is taken (on tagging or periodically), and what to do when the rebuilt resource differs from the original.
  The dashboard's Response page shows a design preview of it; there is no backend.
- Search through Athena when `FilterExpression` stops being viable, and atomic counters (updated from the stream)
  for `/stats` if the table grows.
- A longer range for the Athena reports (`ALLOWED_DAYS` is 7/30/90, so "Total" in the dashboard is exact only for
  severity counts; check S3 retention first, then raise `API_MAX_DAYS` in `frontend/js/data.js`).
- More sequence chains, notification channels beyond email, tunable detection rules from the UI, a per-user
  baselines dashboard, recalibrated severity thresholds against real traffic and MFA-aware scoring.
