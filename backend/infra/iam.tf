locals {
    lambda_roles = toset([
        "detection", "baseline_updater", "incident_consolidator",
        "incident_exporter", "weekly_summary", "soar_response", "compaction",
        "api_incidents", "api_stats", "api_analytics", "api_health", "api_actions", "api_system", "api_reports",
        "report_renderer"
    ])

    # Glue objects the analytics readers (and the compaction job) may use: the catalog, the database and the two incident tables
    glue_catalog_arn = "arn:aws:glue:${var.aws_region}:${data.aws_caller_identity.current.account_id}:catalog"
    glue_incident_resources = [
        local.glue_catalog_arn,
        aws_glue_catalog_database.catalog.arn,
        aws_glue_catalog_table.incidents.arn,
        aws_glue_catalog_table.incidents_parquet.arn
    ]

    # Bedrock: the inference profile plus the foundation model behind it (any region, since the "us." profile routes across regions)
    bedrock_resources = [
        "arn:aws:bedrock:${var.aws_region}:${data.aws_caller_identity.current.account_id}:inference-profile/${var.bedrock_model_id}",
        "arn:aws:bedrock:*::foundation-model/anthropic.claude-sonnet-4-6"
    ]
}

data "aws_iam_policy_document" "lambda_assume" {
    statement {
        actions = ["sts:AssumeRole"]
        principals {
            type = "Service"
            identifiers = ["lambda.amazonaws.com"]
        }
    }
}

resource "aws_iam_role" "lambda" {
    for_each = local.lambda_roles
    name = "${local.prefix}-${replace(each.key, "_", "-")}"
    assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy_attachment" "lambda_logs" {
    for_each = aws_iam_role.lambda
    role = each.value.name
    policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# detection: reads the baseline, updates the tracker, publishes alerts, invokes SOAR
data "aws_iam_policy_document" "detection" {
    statement {
        actions = ["dynamodb:Query"]
        resources = [aws_dynamodb_table.behavior_baseline.arn]
    }
    statement {
        actions = ["dynamodb:UpdateItem"]
        resources = [aws_dynamodb_table.threshold_tracker.arn]
    }
    statement {
        actions = ["sns:Publish"]
        resources = [aws_sns_topic.alerts.arn]
    }
    statement {
        actions = ["lambda:InvokeFunction"]
        resources = [aws_lambda_function.soar_response.arn]
    }
}

resource "aws_iam_role_policy" "detection" {
    name = "detection"
    role = aws_iam_role.lambda["detection"].id
    policy = data.aws_iam_policy_document.detection.json
}

# baseline_updater: only writes to the baseline table
data "aws_iam_policy_document" "baseline_updater" {
    statement {
        actions = ["dynamodb:UpdateItem"]
        resources = [aws_dynamodb_table.behavior_baseline.arn]
    }
}

resource "aws_iam_role_policy" "baseline_updater" {
    name = "baseline-updater"
    role = aws_iam_role.lambda["baseline_updater"].id
    policy = data.aws_iam_policy_document.baseline_updater.json
}

# incident_consolidator: reads the tracker stream, writes incidents, calls Bedrock
data "aws_iam_policy_document" "incident_consolidator" {
    statement {
        actions = ["dynamodb:GetRecords", "dynamodb:GetShardIterator", "dynamodb:DescribeStream"]
        resources = [aws_dynamodb_table.threshold_tracker.stream_arn]
    }
    statement {
        # ListStreams does not support resource-level permissions
        actions = ["dynamodb:ListStreams"]
        resources = ["*"]
    }
    statement {
        actions = ["dynamodb:PutItem"]
        resources = [aws_dynamodb_table.incident_reports.arn]
    }
    statement {
        actions = ["bedrock:InvokeModel"]
        resources = local.bedrock_resources
    }
    statement {
        # Marketplace actions do not support resource-level permissions
        actions = ["aws-marketplace:ViewSubscriptions", "aws-marketplace:Subscribe"]
        resources = ["*"]
    }
}

resource "aws_iam_role_policy" "incident_consolidator" {
    name = "incident-consolidator"
    role = aws_iam_role.lambda["incident_consolidator"].id
    policy = data.aws_iam_policy_document.incident_consolidator.json
}

# incident_exporter: reads the incident stream, writes the original event to raw and the curated row to processed
data "aws_iam_policy_document" "incident_exporter" {
    statement {
        actions = ["dynamodb:GetRecords", "dynamodb:GetShardIterator", "dynamodb:DescribeStream"]
        resources = [aws_dynamodb_table.incident_reports.stream_arn]
    }
    statement {
        actions = ["dynamodb:ListStreams"]
        resources = ["*"]
    }
    statement {
        actions = ["s3:PutObject"]
        resources = ["${aws_s3_bucket.raw.arn}/*", "${aws_s3_bucket.processed.arn}/incidents/*"]
    }
}

resource "aws_iam_role_policy" "incident_exporter" {
    name = "incident-exporter"
    role = aws_iam_role.lambda["incident_exporter"].id
    policy = data.aws_iam_policy_document.incident_exporter.json
}

# weekly_summary: queries Athena (JSON and Parquet tables), reads the processed data, calls Bedrock, publishes the report
data "aws_iam_policy_document" "weekly_summary" {
    statement {
        actions = ["athena:StartQueryExecution", "athena:GetQueryExecution", "athena:GetQueryResults"]
        resources = [aws_athena_workgroup.this.arn]
    }
    statement {
        actions = ["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions"]
        resources = local.glue_incident_resources
    }
    statement {
        actions = ["s3:GetObject"]
        resources = ["${aws_s3_bucket.processed.arn}/incidents/*", "${aws_s3_bucket.processed.arn}/parquet/*"]
    }
    statement {
        actions = ["s3:ListBucket"]
        resources = [aws_s3_bucket.processed.arn]
    }
    statement {
        actions = ["s3:GetObject", "s3:PutObject"]
        resources = ["${aws_s3_bucket.athena_results.arn}/*"]
    }
    statement {
        actions = ["s3:ListBucket", "s3:GetBucketLocation"]
        resources = [aws_s3_bucket.athena_results.arn]
    }
    statement {
        # Only reads the compaction watermark
        actions = ["dynamodb:GetItem"]
        resources = [aws_dynamodb_table.api_cache.arn]
    }
    statement {
        actions = ["sns:Publish"]
        resources = [aws_sns_topic.alerts.arn]
    }
    statement {
        actions = ["bedrock:InvokeModel"]
        resources = local.bedrock_resources
    }
    statement {
        # Writes the data of the report; the PDF is written by the renderer, not by this function
        actions = ["s3:PutObject"]
        resources = ["${aws_s3_bucket.reports.arn}/reports/*"]
    }
}

resource "aws_iam_role_policy" "weekly_summary" {
    name = "weekly-summary"
    role = aws_iam_role.lambda["weekly_summary"].id
    policy = data.aws_iam_policy_document.weekly_summary.json
}

# compaction: runs INSERT INTO incidents_parquet SELECT ... FROM incidents for one day at a time, so it reads incidents/,
# writes (and, on a re-run, deletes) parquet/, and keeps its watermark in the cache table
data "aws_iam_policy_document" "compaction" {
    statement {
        actions = ["athena:StartQueryExecution", "athena:GetQueryExecution", "athena:StopQueryExecution"]
        resources = [aws_athena_workgroup.this.arn]
    }
    statement {
        actions = ["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions"]
        resources = local.glue_incident_resources
    }
    statement {
        actions = ["s3:GetObject"]
        resources = ["${aws_s3_bucket.processed.arn}/incidents/*"]
    }
    statement {
        actions = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"]
        resources = ["${aws_s3_bucket.processed.arn}/parquet/*"]
    }
    statement {
        actions = ["s3:GetBucketLocation"]
        resources = [aws_s3_bucket.processed.arn]
    }
    statement {
        actions = ["s3:ListBucket"]
        resources = [aws_s3_bucket.processed.arn]
        condition {
            test = "StringLike"
            variable = "s3:prefix"
            values = ["", "incidents", "incidents/*", "parquet", "parquet/*"]
        }
    }
    statement {
        actions = ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"]
        resources = ["${aws_s3_bucket.athena_results.arn}/*"]
    }
    statement {
        actions = ["s3:ListBucket", "s3:GetBucketLocation"]
        resources = [aws_s3_bucket.athena_results.arn]
    }
    statement {
        actions = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
        resources = [aws_dynamodb_table.api_cache.arn]
    }
}

resource "aws_iam_role_policy" "compaction" {
    name = "compaction"
    role = aws_iam_role.lambda["compaction"].id
    policy = data.aws_iam_policy_document.compaction.json
}

# soar_response: remediates the four critical actions and records what it did
data "aws_iam_policy_document" "soar_response" {
    statement {
        # The trail that gets attacked is not known in advance, so the scope is every trail of this account in this region
        actions = ["cloudtrail:StartLogging", "cloudtrail:GetTrailStatus", "cloudtrail:CreateTrail"]
        resources = ["arn:aws:cloudtrail:${var.aws_region}:${data.aws_caller_identity.current.account_id}:trail/*"]
    }
    statement {
        # Same idea for keys: any key of this account in this region
        actions = ["kms:EnableKey", "kms:CancelKeyDeletion"]
        resources = ["arn:aws:kms:${var.aws_region}:${data.aws_caller_identity.current.account_id}:key/*"]
    }
    statement {
        # GetResourceConfigHistory does not support resource-level permissions
        actions = ["config:GetResourceConfigHistory"]
        resources = ["*"]
    }
    statement {
        actions = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
        resources = [aws_dynamodb_table.threshold_tracker.arn]
    }
}

resource "aws_iam_role_policy" "soar_response" {
    name = "soar-response"
    role = aws_iam_role.lambda["soar_response"].id
    policy = data.aws_iam_policy_document.soar_response.json
}

# report_renderer: reads report.json and writes report.pdf next to it, nothing else
data "aws_iam_policy_document" "report_renderer" {
    statement {
        actions = ["s3:GetObject", "s3:PutObject"]
        resources = ["${aws_s3_bucket.reports.arn}/reports/*"]
    }
}

resource "aws_iam_role_policy" "report_renderer" {
    name = "report-renderer"
    role = aws_iam_role.lambda["report_renderer"].id
    policy = data.aws_iam_policy_document.report_renderer.json
}

# Dead-letter queue: Lambda sends failed async events (destinations, dead_letter_config) and failed stream
# batches with the role of the function itself. The API functions are synchronous, so they do not get this
locals {
    dlq_roles = toset([
        "detection", "baseline_updater", "soar_response", "weekly_summary",
        "incident_consolidator", "incident_exporter", "compaction", "report_renderer"
    ])
}

data "aws_iam_policy_document" "dlq_send" {
    statement {
        actions = ["sqs:SendMessage"]
        resources = [aws_sqs_queue.pipeline_dlq.arn]
    }
}

resource "aws_iam_role_policy" "dlq_send" {
    for_each = local.dlq_roles
    name = "dlq-send"
    role = aws_iam_role.lambda[each.key].id
    policy = data.aws_iam_policy_document.dlq_send.json
}

# API functions: read-only access to the incidents, one policy per function
data "aws_iam_policy_document" "api_incidents" {
    statement {
        actions = ["dynamodb:Query", "dynamodb:GetItem"]
        resources = [aws_dynamodb_table.incident_reports.arn]
    }
}

resource "aws_iam_role_policy" "api_incidents" {
    name = "api-incidents"
    role = aws_iam_role.lambda["api_incidents"].id
    policy = data.aws_iam_policy_document.api_incidents.json
}

# api_actions: the only API function that writes. UpdateItem on the incidents and nothing else
# (no PutItem, so it cannot create or replace an incident; no read, the update returns what it needs)
data "aws_iam_policy_document" "api_actions" {
    statement {
        actions = ["dynamodb:UpdateItem"]
        resources = [aws_dynamodb_table.incident_reports.arn]
    }
    # Only to turn the caller's Cognito username into the e-mail shown in the status history
    statement {
        actions = ["cognito-idp:AdminGetUser"]
        resources = [aws_cognito_user_pool.this.arn]
    }
}

resource "aws_iam_role_policy" "api_actions" {
    name = "api-actions"
    role = aws_iam_role.lambda["api_actions"].id
    policy = data.aws_iam_policy_document.api_actions.json
}

# api_stats: counts the incidents and keeps the result in the cache table
data "aws_iam_policy_document" "api_stats" {
    statement {
        actions = ["dynamodb:Query"]
        resources = [aws_dynamodb_table.incident_reports.arn]
    }
    statement {
        actions = ["dynamodb:GetItem", "dynamodb:PutItem"]
        resources = [aws_dynamodb_table.api_cache.arn]
    }
}

resource "aws_iam_role_policy" "api_stats" {
    name = "api-stats"
    role = aws_iam_role.lambda["api_stats"].id
    policy = data.aws_iam_policy_document.api_stats.json
}

# api_analytics: reads the newest incident as the cache version, runs Athena, keeps the answers in the cache table
data "aws_iam_policy_document" "api_analytics" {
    statement {
        actions = ["dynamodb:Query"]
        resources = [aws_dynamodb_table.incident_reports.arn]
    }
    statement {
        actions = ["dynamodb:GetItem", "dynamodb:PutItem"]
        resources = [aws_dynamodb_table.api_cache.arn]
    }
    statement {
        actions = ["athena:StartQueryExecution", "athena:GetQueryExecution", "athena:GetQueryResults", "athena:StopQueryExecution"]
        resources = [aws_athena_workgroup.this.arn]
    }
    statement {
        actions = ["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions"]
        resources = local.glue_incident_resources
    }
    statement {
        actions = ["s3:GetObject"]
        resources = ["${aws_s3_bucket.processed.arn}/incidents/*", "${aws_s3_bucket.processed.arn}/parquet/*"]
    }
    statement {
        actions = ["s3:ListBucket"]
        resources = [aws_s3_bucket.processed.arn]
    }
    statement {
        actions = ["s3:GetObject", "s3:PutObject"]
        resources = ["${aws_s3_bucket.athena_results.arn}/*"]
    }
    statement {
        actions = ["s3:ListBucket", "s3:GetBucketLocation"]
        resources = [aws_s3_bucket.athena_results.arn]
    }
}

resource "aws_iam_role_policy" "api_analytics" {
    name = "api-analytics"
    role = aws_iam_role.lambda["api_analytics"].id
    policy = data.aws_iam_policy_document.api_analytics.json
}

# api_system: reads the alarms of this stack, the size of the dead-letter queue and the PipelineErrors metric,
# and keeps its answer for a minute in the cache table. Read-only everywhere except that one cache item
data "aws_iam_policy_document" "api_system" {
    #checkov:skip=CKV_AWS_356:DescribeAlarms is authorized against "*" (scoped ARNs were denied on AWS); it only reads alarm metadata
    statement {
        # Scoped to the alarm ARNs, DescribeAlarms was denied on AWS (Settings showed "Unavailable"): the call is
        # authorized against "*", the prefix is only a filter. It returns alarm metadata, nothing else
        actions = ["cloudwatch:DescribeAlarms"]
        resources = ["*"]
    }
    # GetMetricData does not support resource-level permissions, so "*" is the only possible value and no
    # condition can narrow it. It can only read metric values, nothing else, and the function only asks for SIEMLite/PipelineErrors
    statement {
        actions = ["cloudwatch:GetMetricData"]
        resources = ["*"]
    }
    statement {
        actions = ["sqs:GetQueueAttributes"]
        resources = [aws_sqs_queue.pipeline_dlq.arn]
    }
    statement {
        actions = ["dynamodb:GetItem", "dynamodb:PutItem"]
        resources = [aws_dynamodb_table.api_cache.arn]
    }
}

# api_reports: lists the report folders, reads report.json and signs the download link of report.pdf.
# The presigned URL carries the permissions of this role, so GetObject is limited to reports/
data "aws_iam_policy_document" "api_reports" {
    statement {
        actions = ["s3:ListBucket"]
        resources = [aws_s3_bucket.reports.arn]
        condition {
            test = "StringLike"
            variable = "s3:prefix"
            values = ["reports/*"]
        }
    }
    statement {
        actions = ["s3:GetObject"]
        resources = ["${aws_s3_bucket.reports.arn}/reports/*"]
    }
    statement {
        actions = ["dynamodb:GetItem", "dynamodb:PutItem"]
        resources = [aws_dynamodb_table.api_cache.arn]
    }
}

resource "aws_iam_role_policy" "api_system" {
    name = "api-system"
    role = aws_iam_role.lambda["api_system"].id
    policy = data.aws_iam_policy_document.api_system.json
}

resource "aws_iam_role_policy" "api_reports" {
    name = "api-reports"
    role = aws_iam_role.lambda["api_reports"].id
    policy = data.aws_iam_policy_document.api_reports.json
}

# CodeBuild service role for the renderer image: reads the source zip, pushes to its own repository, writes its own logs
data "aws_iam_policy_document" "codebuild_assume" {
    statement {
        actions = ["sts:AssumeRole"]
        principals {
            type = "Service"
            identifiers = ["codebuild.amazonaws.com"]
        }
    }
}

resource "aws_iam_role" "report_image_build" {
    name = "${local.prefix}-report-image-build"
    assume_role_policy = data.aws_iam_policy_document.codebuild_assume.json
}

data "aws_iam_policy_document" "report_image_build" {
    statement {
        # GetAuthorizationToken does not support resource-level permissions
        actions = ["ecr:GetAuthorizationToken"]
        resources = ["*"]
    }
    statement {
        actions = [
            "ecr:BatchCheckLayerAvailability", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart",
            "ecr:CompleteLayerUpload", "ecr:PutImage"
        ]
        resources = [aws_ecr_repository.report_renderer.arn]
    }
    statement {
        actions = ["s3:GetObject", "s3:GetObjectVersion"]
        resources = ["${aws_s3_bucket.reports.arn}/build-src/*"]
    }
    statement {
        actions = ["s3:GetBucketLocation"]
        resources = [aws_s3_bucket.reports.arn]
    }
    statement {
        actions = ["logs:CreateLogStream", "logs:PutLogEvents"]
        resources = [aws_cloudwatch_log_group.report_image_build.arn, "${aws_cloudwatch_log_group.report_image_build.arn}:*"]
    }
}

resource "aws_iam_role_policy" "report_image_build" {
    name = "report-image-build"
    role = aws_iam_role.report_image_build.id
    policy = data.aws_iam_policy_document.report_image_build.json
}
