# Security model of the query path

Scope: the API, Cognito and the dashboard. The security of the detection pipeline itself (least-privilege
roles per Lambda, KMS, SOAR boundaries) is covered in the README.

## Threat model

The API is public by nature: API Gateway exposes a URL on the internet, and so would any desktop client.
The question is not "can it be reached" but "what can a stranger do with it". Design goal: nothing without a
valid token, and nothing destructive even with one. Since 1.2 there is one write, the incident status
(see [the write path](#the-write-path-incident-status)); it cannot delete or alter evidence.

| Threat | Mitigation |
|---|---|
| Unauthenticated access | JWT authorizer on every route except `/health`. The token is validated by API Gateway (signature, issuer, expiry, audience = app client id) before any Lambda runs, so unauthenticated traffic costs no compute |
| Injection through parameters | Second, independent defense inside each Lambda: severity whitelist, integers parsed and range-checked, text params ≤ 64 chars, `days` ∈ {7,30,90}, cursor decoded and validated, fixed SQL for Athena (only an integer timestamp is interpolated), DynamoDB expressions built with the SDK's condition builders, never string concatenation |
| Stored XSS via event data (attacker-controlled IPs, user names, ARNs) | Frontend writes every API value with `textContent`, never `innerHTML` |
| Token theft via XSS | Strict CSP when served from CloudFront (`script-src 'self'`, `frame-ancestors 'none'`, no inline script); tokens in `sessionStorage` (cleared on tab close) |
| CSRF | Not applicable: authentication is a `Bearer` header added by JavaScript, not a cookie, so the browser never attaches credentials on its own. SameSite cookies are therefore unnecessary |
| DoS / cost abuse | Stage throttling 10 rps / burst 20; Athena per-query cutoff of 1 GiB; cache with 60 s floor; Lambda timeouts (3–29 s) and 128 MB |
| Brute force on login | Cognito hosted UI with its built-in throttling and password policy (12 chars) |
| Information leak in errors | 500 responses return only a `requestId`; details go to CloudWatch via `logger.exception` |
| Over-privileged functions | One IAM role per Lambda. `api_actions` (the only writer): `dynamodb:UpdateItem` on the incidents table, nothing else. `api_incidents`: Query/GetItem on one table. `api_stats`: Query + cache Get/Put. `api_system`: `cloudwatch:DescribeAlarms` on the alarms of this stack only, `sqs:GetQueueAttributes` on the dead-letter queue, cache Get/Put, and `cloudwatch:GetMetricData` on `*` (the action has no resource-level permissions; it only reads metric values). `api_analytics`: Athena on one workgroup, Glue read, S3 read on processed bucket, S3 write on the Athena results bucket only. `compaction`: Athena on the same workgroup, Glue read on the two incident tables, S3 read on `incidents/`, S3 write and delete on `parquet/` only, and Get/Update on the cache table |
| Wrong-origin browser calls | CORS restricted to `dashboard_origins` (not `*`) |

Two layers on purpose: **token validation** answers "who are you" and lives in API Gateway;
**input validation** answers "is what you sent safe" and lives in the code. A valid user can still send
hostile input, and a bug in one layer should not become a vulnerability.

## The write path: incident status

`POST /incidents/{severity}/{timestamp}/status` is the only route that changes data. What could go wrong, and
what stops it:

| Threat | Mitigation |
|---|---|
| A viewer (or any signed-in user) changes a status | API Gateway only checks the token. The `api_actions` Lambda reads `cognito:groups` from the validated claims and returns 403 unless `admin` is in it, before it looks at the path or the body. The claim is parsed as a list or as the string API Gateway produces (`[admin viewer]`) and compared by exact group name, so `superadmin` does not match. A viewer also learns nothing about whether an incident exists (403, not 404) |
| Forged claims | The claims come from `requestContext.authorizer.jwt`, which API Gateway fills after validating the signature. The Lambda never reads the `Authorization` header or the body for identity |
| Writing other attributes (score, severity, response, insights) | The body accepts only `status` and `note`; any other field is a 400. The `UpdateExpression` is fixed and sets four attributes (`status`, `statusUpdatedAt`, `statusUpdatedBy`, `statusHistory`); no request value reaches an attribute name or the expression text |
| Creating junk items or overwriting an incident | The role has no `PutItem`, and the update has `ConditionExpression attribute_exists(incidentId)`, so a wrong key is a 404 instead of a new nearly empty item |
| Oversized or hostile input | Body at most 4 KiB, note at most 500 characters, `status` allow-listed, path values validated with the same helper as the detail route. The dashboard renders notes and authors with `textContent` |
| Someone denies having changed a status | Every change appends `{status, at, by, note}` to `statusHistory` inside the incident item, and `statusUpdatedBy` keeps the last author. `by` is the e-mail claim if present, else the Cognito username (the access token carries the username, not the e-mail), else the `sub`. The Lambda refuses to write if it cannot identify the caller |
| Tampering with the trail itself | The history is written by the API only, but an IAM principal with write access to the table (for example the account administrator) could edit it. There is no CloudTrail data-event logging of DynamoDB item writes in this project (data events are not enabled, to keep the cost down), so the item is the only record and it is **not tamper-proof**. Point-in-time recovery is on, which gives you earlier versions of the table. Treat the trail as an operational record, not as forensic evidence |
| CSRF on the write | Same reasoning as the reads: the token is a `Bearer` header set by the page's JavaScript, no cookie, so a third-party page cannot make the browser send it |
| Lost updates | Two admins changing the same incident at once both succeed and both appear in the history, in the order DynamoDB applied them (`list_append` is atomic). There is no "expected previous status" check; the history shows what happened |

The dashboard hides the buttons from viewers by reading the groups of the access token. That is cosmetic: the
check that counts is the one in the Lambda.

## Weekly PDF reports

- **Storage.** The reports bucket (`reports/`, `build-src/`) has all public access blocked, SSE-S3 and a policy that
  denies non-HTTPS requests. No principal can write `reports/*` except `weekly_summary` (JSON) and `report_renderer`
  (PDF); `api_reports` can only list with the `reports/` prefix and read `reports/*`.
- **Downloads.** The browser never gets bucket access. `GET /reports/{date}` (any signed-in group) signs a SigV4 GET URL
  that expires after 300 seconds, with `Content-Disposition: attachment`. The date is validated strictly before it is
  used in a key. A leaked link works for at most 5 minutes; anyone who holds it can read that one report. The dashboard
  follows it by navigation, so `connect-src` in the CSP is unchanged.
- **Untrusted text in LaTeX.** The narrative comes from a model and the IPs and techniques from event data. Every value
  goes through `latex_escape()` before it is placed in the template, in a single substitution pass, and `pdflatex`
  runs with `-no-shell-escape` and a 40-second timeout inside a read-only Lambda (only `/tmp` is writable). Characters
  outside the font's range are replaced by `?`, so they cannot break compilation.
- **Logs.** A failed render logs the error type and the last 30 lines of the LaTeX log; those lines can quote a few
  words of the report. Nothing else from the report is logged.
- **Build path.** The CodeBuild project runs in privileged mode (needed for Docker). Its role can read only the
  `build-src/` zip of this repository, push to its own ECR repository and write its own log group. The base image
  comes from the public ECR mirror and the repository has scan-on-push, immutable tags and AES256 encryption (a CMK
  is future work, like the other buckets).

## Authentication

- Cognito user pool, `username_attributes = email`, admin-create-only (no self sign-up).
- App client without secret (a browser cannot keep one), Authorization Code flow + **PKCE**.
- Scopes `openid email`. Access token 60 min, ID token 60 min, refresh token 30 days.
- Groups `admin` and `viewer`. The first admin is created by Terraform with `alert_email`; Cognito emails a
  temporary password.
- `enable_cli_auth = true` adds `ALLOW_ADMIN_USER_PASSWORD_AUTH` so tokens can be obtained with the AWS CLI
  during testing. **Set it to `false` in any shared or long-lived deployment.**
- MFA is optional through `cognito_mfa` (`OFF` by default, `OPTIONAL` or `ON`). Only authenticator apps (TOTP) are
  enabled, no SMS. With `ON`, the hosted login asks each user to set up an authenticator app at the next sign-in
  (including the first admin, after the temporary password). **Recommended `ON` for any shared deployment.** With
  `OPTIONAL`, each user decides, so it protects nobody who does not opt in. The hosted-UI enrollment flow has not been
  validated on AWS.
- Logs: the Lambda log groups are kept `log_retention_days` (default 30) with the AWS managed encryption. They hold
  error types and counts, not user data. A longer retention for audit purposes is a variable change.
- With a write path, an admin account without MFA matters more: turn MFA on first.

## Frontend hosting

Private S3 bucket + CloudFront with Origin Access Control. The bucket is never public; CloudFront is the
only reader. A response-headers policy sets:

- `Content-Security-Policy` (`default-src 'self'`, `connect-src` limited to the API and Cognito domains,
  `frame-ancestors 'none'`, `object-src 'none'`; `style-src 'self'` is enough: the page sets styles through the
  CSSOM (`element.style`), never as `style` attributes in markup, which CSP does not block. Checked by running every
  page, the technique card, the palette, the session dialog and the expanded cards against
  `default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:` with zero violations)
- `Strict-Transport-Security`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy`

Session handling in the page: tokens live in `sessionStorage`; after `idleMinutes` without activity (30 by default,
`config.js`) a warning dialog appears for 60 seconds and then the session ends and Cognito's logout page is
called. Only the person's own input counts as activity, not the automatic refresh. This limits the time a screen
with security data stays open on an unattended computer; the API's authorizer remains the real access control.

A public URL does not by itself make a static page vulnerable: it contains no secrets and no data (the data
sits behind the API). The real risks are XSS and token handling, covered above. AWS Shield Standard
(included) absorbs volumetric DDoS at the CloudFront edge; WAF rate rules are future work (see the [roadmap](roadmap.md)).

## Known gaps (future work, see the [roadmap](roadmap.md))

- MFA is available but off by default (see Authentication).
- AWS WAF in front of CloudFront/API Gateway.
- Rotation of the long-lived IAM access key used for local administration.
- Customer-managed KMS keys for S3, the API log group and DynamoDB (Checkov findings are skipped, with the
  reason, in `.checkov.yaml` or inline).
- API access-log retention is 365 days without a CMK (inline skip `CKV_AWS_158`). The Lambda log groups have no CMK
  either and keep 30 days by default (global skips `CKV_AWS_158` and `CKV_AWS_338`, with reasons in `.checkov.yaml`).
- The dead-letter queue uses SQS-managed encryption. Its resource policy only lets this stack's EventBridge rules
  send (`aws:SourceArn`); the Lambda roles send with a policy limited to that one queue. The queue can hold event
  details (user names, IPs), so keep read access to it limited to administrators.
- Throttling is configured at stage level; per-route limits are documented but not exercised.
