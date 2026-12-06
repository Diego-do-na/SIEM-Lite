# Deployment and replication

Anyone can fork the repository and deploy it into their own AWS account.

## Prerequisites

- AWS account and credentials with permission to create the resources (IAM, Lambda, DynamoDB, S3, Glue,
  Athena, API Gateway, Cognito, SNS, EventBridge, ECR, CodeBuild, CloudTrail/Config if enabled).
- Terraform >= 1.5, AWS CLI v2, Python 3.12 (only for local checks). `terraform apply` itself calls the AWS CLI
  (`scripts/build-report-image.sh`) and needs `bash`, but no Docker: the image of the report renderer is built
  in AWS by CodeBuild.
- Amazon Bedrock access to the model in `bedrock_model_id` (default `us.anthropic.claude-sonnet-4-6`),
  enabled in the target region.

## Variables

Copy `backend/infra/terraform.tfvars.example` to `terraform.tfvars` (git-ignored):

| Variable | Default | Notes |
|---|---|---|
| `aws_region` | none | e.g. `us-west-2`. The CodeBuild build and the AWS CLI calls of the apply use this region |
| `alert_email` | none | Receives SNS alerts and becomes the first Cognito admin user |
| `enable_behavior_baseline` | none | Rule 3 multiplier |
| `enable_cloudtrail` | `false` | `true` creates the multi-region trail; leave `false` if you already have one |
| `enable_config` | `false` | AWS Config recorder used by SOAR to recreate a deleted trail |
| `enable_event_rules` | `true` | `false` deploys everything without wiring CloudTrail events into detection (safe for testing) |
| `dashboard_origins` | `["http://localhost:5173"]` | Origins allowed by CORS and by the Cognito callback/logout URLs |
| `monthly_budget_usd` | `5` | Account-wide monthly budget; emails `alert_email` at 80% actual and 100% forecast |
| `enable_cli_auth` | `false` | Tokens via CLI, only for testing with `scripts/smoke-test.sh`. Keep `false` for anything shared |
| `log_retention_days` | `30` | Retention of the Lambda log groups; must be a value CloudWatch Logs accepts (validated) |
| `cognito_mfa` | `"OFF"` | `"OFF"`, `"OPTIONAL"` or `"ON"`. `"ON"` makes every user set up an authenticator app at the next sign-in; recommended for shared deployments. With `enable_cli_auth` and MFA `ON`, the admin password flow used by the smoke test may not work (to be validated), so test with `OFF` |

## Deploy

```bash
cd backend/infra
terraform init
terraform validate
terraform plan
terraform apply
terraform output
```

After the first apply, compact the existing days into Parquet once (the daily schedule would otherwise do it
about 10 days per run, with analytics falling back to JSON for the days not compacted yet):

```bash
../../scripts/compact-backfill.sh                      # from the watermark (or 90 days back) up to yesterday
../../scripts/compact-backfill.sh 2026-01-01 2026-03-31   # or an explicit range (UTC dates)
```

It is safe to repeat. Until the watermark exists, every query reads the JSON table only, so nothing breaks if
you skip this step. After compaction, `../../scripts/measure-athena-scan.sh FROM TO` compares what Athena scans on
`incidents` and `incidents_parquet` for a range of compacted days.

The first apply also builds the container image of the weekly report renderer. Terraform zips
`backend/functions/pipeline/report_renderer` and `backend/shared`, uploads the zip to the reports bucket and runs
`scripts/build-report-image.sh`, which starts a CodeBuild build and waits for it (about 5 to 10 minutes, the
apply seems stuck on `terraform_data.report_renderer_image` meanwhile; progress lines are printed every 15
seconds). If the build fails, the script prints the build status and a link to the CloudWatch log, and the apply
stops before creating the Lambda; fix the cause and apply again. The image tag is a hash of the sources, so later
applies build again only when the renderer, its template, `Dockerfile` or `backend/shared` change, and the
script does nothing if the tag is already in ECR. To get a report now (instead of waiting for Sunday 07:00 UTC)
run `../../scripts/run-weekly-report.sh`.

Outputs used later: `api_url`, `cognito_user_pool_id`, `cognito_client_id`, `cognito_login_url`, `frontend_url`.

The dashboard is deployed by the same `apply`: private S3 bucket, CloudFront with Origin Access Control,
security headers, and a `config.js` generated from the other resources. The first CloudFront deploy takes
5-10 minutes. Open `frontend_url` to use it. Editing a file under `frontend/` and running `terraform apply`
uploads the changed objects.

## First login

Cognito emails a temporary password to `alert_email`. Either log in on the hosted page and change it, or
set a permanent one from the CLI:

```bash
aws cognito-idp admin-set-user-password \
  --user-pool-id <cognito_user_pool_id> \
  --username <alert_email> \
  --password '<12+ chars>' --permanent
```

## Run the dashboard locally

```bash
cd frontend
cp config.example.js config.js     # fill with terraform output
python3 -m http.server 5173
```

Open http://localhost:5173. See [frontend/README.md](../frontend/README.md).

## Verify

With `enable_cli_auth = true` in your `terraform.tfvars`, `scripts/smoke-test.sh` runs the checks below
(and `scripts/seed-incidents.sh` inserts synthetic incidents to exercise the whole pipeline):

```bash
cd backend/infra
SMOKE_EMAIL=<alert_email> SMOKE_PASSWORD='<permanent password>' ../../scripts/smoke-test.sh
../../scripts/seed-incidents.sh
```

By hand:

```bash
API=$(terraform output -raw api_url)
curl -s "$API/health"                                   # 200, no token

TOKEN=$(aws cognito-idp admin-initiate-auth \
  --user-pool-id <pool> --client-id <client> \
  --auth-flow ADMIN_USER_PASSWORD_AUTH \
  --auth-parameters USERNAME=<email>,PASSWORD='<password>' \
  --query 'AuthenticationResult.AccessToken' --output text)

curl -s -o /dev/null -w '%{http_code}\n' "$API/incidents"                       # 401
curl -s -H "Authorization: Bearer $TOKEN" "$API/incidents?limit=5"              # 200
curl -s -H "Authorization: Bearer $TOKEN" "$API/stats"
curl -s -H "Authorization: Bearer $TOKEN" "$API/analytics/top-ips?days=7"
```

Test the pipeline end to end by writing a synthetic item to the `incident_reports` table; the stream
triggers the exporter and the object appears under `s3://<processed bucket>/incidents/day=YYYY-MM-DD/`. Then query
it from Athena (database `<prefix>_catalog`, workgroup `<prefix>-workgroup`, table `incidents`).

## Tear down

```bash
terraform destroy
```

The Athena results bucket and the reports bucket (reports and build zips, all regenerable) are removed with their files, and the ECR repository with its images. The `raw` and `processed` buckets hold
incident data and are deliberately not destroyed while they contain objects: empty them first.

```bash
aws s3 rm s3://<raw bucket> --recursive
aws s3 rm s3://<processed bucket> --recursive
terraform destroy
```

The Lambda log groups (`/siem-lite/<prefix>/<function>`) are managed by Terraform and are removed by `destroy`.

If the stack was deployed before this change, Lambda had created `/aws/lambda/<function>` groups by itself (no
expiry, outside Terraform). After `apply` the functions write to the new groups, so the old ones are unused and
can be deleted by hand:

```bash
aws logs describe-log-groups --log-group-name-prefix /aws/lambda/<prefix>- --query 'logGroups[].logGroupName'
aws logs delete-log-group --log-group-name /aws/lambda/<function>   # one per function
```

## CI

`.github/workflows/ci.yml` runs `terraform validate` and Checkov on every pull request. The `protect-main`
ruleset requires both checks and a pull request to merge into `main`. Accepted Checkov findings are skipped
with a reason, either globally in `backend/infra/.checkov.yaml` or inline next to the resource
(`# checkov:skip=ID:reason`); inline is preferred when the exception applies to a single resource.
