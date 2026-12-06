locals {
    runtime = "python3.14"
    functions_with_shared = toset(["detection", "baseline_updater", "incident_consolidator", "weekly_summary"])
    functions_standalone = toset(["incident_exporter", "soar_response", "compaction"])
    functions_api = toset(["incidents", "stats", "analytics", "health", "actions", "system", "reports"])

    # API Gateway gives up at 30 seconds, so analytics (it may wait for Athena) stays just under
    api_function_timeout = {
        incidents = 10
        stats = 10
        analytics = 29
        health = 3
        actions = 10
        system = 10
        reports = 10
    }

    api_function_env = {
        incidents = {
            INCIDENT_TABLE_NAME = aws_dynamodb_table.incident_reports.name
        }
        stats = {
            INCIDENT_TABLE_NAME = aws_dynamodb_table.incident_reports.name
            CACHE_TABLE_NAME = aws_dynamodb_table.api_cache.name
        }
        analytics = {
            INCIDENT_TABLE_NAME = aws_dynamodb_table.incident_reports.name
            CACHE_TABLE_NAME = aws_dynamodb_table.api_cache.name
            ATHENA_DATABASE = aws_glue_catalog_database.catalog.name
            ATHENA_TABLE = aws_glue_catalog_table.incidents.name
            ATHENA_PARQUET_TABLE = aws_glue_catalog_table.incidents_parquet.name
            ATHENA_WORKGROUP = aws_athena_workgroup.this.name
        }
        health = {}
        actions = {
            INCIDENT_TABLE_NAME = aws_dynamodb_table.incident_reports.name
            USER_POOL_ID = aws_cognito_user_pool.this.id
        }
        system = {
            CACHE_TABLE_NAME = aws_dynamodb_table.api_cache.name
            PREFIX = local.prefix
            DLQ_URL = aws_sqs_queue.pipeline_dlq.url
        }
        reports = {
            REPORTS_BUCKET = aws_s3_bucket.reports.bucket
            CACHE_TABLE_NAME = aws_dynamodb_table.api_cache.name
        }
    }
}

# Functions that import the shared package: handler at the zip root, shared/ next to it
data "archive_file" "with_shared" {
    for_each = local.functions_with_shared
    type = "zip"
    output_path = "${path.module}/build/${each.key}.zip"

    source {
        content = file("${path.module}/../functions/pipeline/${each.key}/handler.py")
        filename = "handler.py"
    }

    dynamic "source" {
        for_each = fileset("${path.module}/../shared", "*.py")
        content {
            content = file("${path.module}/../shared/${source.value}")
            filename = "shared/${source.value}"
        }
    }
}

# API functions: same layout as above, but the handlers live in functions/api
data "archive_file" "api" {
    for_each = local.functions_api
    type = "zip"
    output_path = "${path.module}/build/api_${each.key}.zip"

    source {
        content = file("${path.module}/../functions/api/${each.key}/handler.py")
        filename = "handler.py"
    }

    dynamic "source" {
        for_each = fileset("${path.module}/../shared", "*.py")
        content {
            content = file("${path.module}/../shared/${source.value}")
            filename = "shared/${source.value}"
        }
    }
}

# Functions with no local imports: the folder is zipped as is
data "archive_file" "standalone" {
    for_each = local.functions_standalone
    type = "zip"
    source_dir = "${path.module}/../functions/pipeline/${each.key}"
    output_path = "${path.module}/build/${each.key}.zip"
}

resource "aws_lambda_function" "detection" {
    function_name = "${local.prefix}-detection"
    role = aws_iam_role.lambda["detection"].arn
    runtime = local.runtime
    handler = "handler.lambda_handler"
    timeout = 10
    memory_size = 128
    filename = data.archive_file.with_shared["detection"].output_path
    source_code_hash = data.archive_file.with_shared["detection"].output_base64sha256

    logging_config {
        log_format = "Text"
        log_group = aws_cloudwatch_log_group.lambda["detection"].name
    }

    # Async invocation: an event that fails every attempt is kept in the queue
    dead_letter_config {
        target_arn = aws_sqs_queue.pipeline_dlq.arn
    }

    environment {
        variables = {
            THRESHOLD_TABLE_NAME = aws_dynamodb_table.threshold_tracker.name
            BASELINE_TABLE_NAME = aws_dynamodb_table.behavior_baseline.name
            SOAR_RESPONSE_FUNCTION_NAME = aws_lambda_function.soar_response.function_name
            ALERT_TOPIC_ARN = aws_sns_topic.alerts.arn
            ENABLE_BEHAVIOR_BASELINE = tostring(var.enable_behavior_baseline)
            BASELINE_N0_DAYS = tostring(var.baseline_n0_days)
            BASELINE_Z_LOW = tostring(var.baseline_z_low)
            BASELINE_Z_HIGH = tostring(var.baseline_z_high)
            BASELINE_TIME_AMPLITUDE = tostring(var.baseline_time_amplitude)
            BASELINE_IP_BUMP_SAME_RANGE = tostring(var.baseline_ip_bump_same_range)
            BASELINE_IP_BUMP_NEW_RANGE = tostring(var.baseline_ip_bump_new_range)
            BASELINE_M_MAX = tostring(var.baseline_m_max)
        }
    }

    # The role must be allowed to send to the queue before Lambda validates the configuration
    depends_on = [aws_iam_role_policy.dlq_send]
}

resource "aws_lambda_function" "baseline_updater" {
    function_name = "${local.prefix}-baseline-updater"
    role = aws_iam_role.lambda["baseline_updater"].arn
    runtime = local.runtime
    handler = "handler.lambda_handler"
    timeout = 10
    memory_size = 128
    filename = data.archive_file.with_shared["baseline_updater"].output_path
    source_code_hash = data.archive_file.with_shared["baseline_updater"].output_base64sha256

    logging_config {
        log_format = "Text"
        log_group = aws_cloudwatch_log_group.lambda["baseline_updater"].name
    }

    # Async invocation: an event that fails every attempt is kept in the queue
    dead_letter_config {
        target_arn = aws_sqs_queue.pipeline_dlq.arn
    }

    environment {
        variables = {
            BASELINE_TABLE_NAME = aws_dynamodb_table.behavior_baseline.name
            IP_TTL_DAYS = tostring(var.ip_ttl_days)
            BASELINE_Z_LOW = tostring(var.baseline_z_low)
            BASELINE_Z_HIGH = tostring(var.baseline_z_high)
            BASELINE_IP_BUMP_SAME_RANGE = tostring(var.baseline_ip_bump_same_range)
            BASELINE_IP_BUMP_NEW_RANGE = tostring(var.baseline_ip_bump_new_range)
        }
    }

    # The role must be allowed to send to the queue before Lambda validates the configuration
    depends_on = [aws_iam_role_policy.dlq_send]
}

resource "aws_lambda_function" "incident_consolidator" {
    # checkov:skip=CKV_AWS_116:Invoked by a DynamoDB stream, not asynchronously. A Lambda DLQ does not apply; failed batches go to the event source mapping on_failure destination (the pipeline DLQ)
    function_name = "${local.prefix}-incident-consolidator"
    role = aws_iam_role.lambda["incident_consolidator"].arn
    runtime = local.runtime
    handler = "handler.lambda_handler"
    timeout = 30
    memory_size = 128
    filename = data.archive_file.with_shared["incident_consolidator"].output_path
    source_code_hash = data.archive_file.with_shared["incident_consolidator"].output_base64sha256

    logging_config {
        log_format = "Text"
        log_group = aws_cloudwatch_log_group.lambda["incident_consolidator"].name
    }

    environment {
        variables = {
            INCIDENT_TABLE_NAME = aws_dynamodb_table.incident_reports.arn
            BEDROCK_MODEL_ID = var.bedrock_model_id
        }
    }
}

resource "aws_lambda_function" "incident_exporter" {
    # checkov:skip=CKV_AWS_116:Invoked by a DynamoDB stream, not asynchronously. A Lambda DLQ does not apply; failed batches go to the event source mapping on_failure destination (the pipeline DLQ)
    function_name = "${local.prefix}-incident-exporter"
    role = aws_iam_role.lambda["incident_exporter"].arn
    runtime = local.runtime
    handler = "handler.lambda_handler"
    timeout = 10
    memory_size = 128
    filename = data.archive_file.standalone["incident_exporter"].output_path
    source_code_hash = data.archive_file.standalone["incident_exporter"].output_base64sha256

    logging_config {
        log_format = "Text"
        log_group = aws_cloudwatch_log_group.lambda["incident_exporter"].name
    }

    environment {
        variables = {
            RAW_BUCKET_NAME = aws_s3_bucket.raw.bucket
            PROCESSED_BUCKET_NAME = aws_s3_bucket.processed.bucket
        }
    }
}

resource "aws_lambda_function" "weekly_summary" {
    function_name = "${local.prefix}-weekly-summary"
    role = aws_iam_role.lambda["weekly_summary"].arn
    runtime = local.runtime
    handler = "handler.lambda_handler"
    timeout = 30
    memory_size = 128
    filename = data.archive_file.with_shared["weekly_summary"].output_path
    source_code_hash = data.archive_file.with_shared["weekly_summary"].output_base64sha256

    logging_config {
        log_format = "Text"
        log_group = aws_cloudwatch_log_group.lambda["weekly_summary"].name
    }

    # Async invocation: an event that fails every attempt is kept in the queue
    dead_letter_config {
        target_arn = aws_sqs_queue.pipeline_dlq.arn
    }

    environment {
        variables = {
            SNS_TOPIC_ARN = aws_sns_topic.alerts.arn
            ATHENA_DATABASE = aws_glue_catalog_database.catalog.name
            ATHENA_TABLE = aws_glue_catalog_table.incidents.name
            ATHENA_PARQUET_TABLE = aws_glue_catalog_table.incidents_parquet.name
            CACHE_TABLE_NAME = aws_dynamodb_table.api_cache.name
            ATHENA_OUTPUT_LOCATION = "s3://${aws_s3_bucket.athena_results.bucket}/"
            ATHENA_WORKGROUP = aws_athena_workgroup.this.name
            BEDROCK_MODEL_ID = var.bedrock_model_id
            REPORTS_BUCKET = aws_s3_bucket.reports.bucket
        }
    }

    # The role must be allowed to send to the queue before Lambda validates the configuration
    depends_on = [aws_iam_role_policy.dlq_send]
}

# Turns report.json into report.pdf with LaTeX. TeX Live is far over the 250 MB limit of a zip package, so this
# is the one function packaged as a container image (still serverless: it runs only when a report is written).
# The image is built in AWS by CodeBuild (codebuild.tf), so no Docker is needed on the machine that runs Terraform
resource "aws_lambda_function" "report_renderer" {
    function_name = "${local.prefix}-report-renderer"
    role = aws_iam_role.lambda["report_renderer"].arn
    package_type = "Image"
    image_uri = "${aws_ecr_repository.report_renderer.repository_url}:${local.report_renderer_tag}"
    architectures = ["arm64"]
    timeout = 120
    memory_size = 1024

    logging_config {
        log_format = "Text"
        log_group = aws_cloudwatch_log_group.lambda["report_renderer"].name
    }

    # Async invocation (S3 event): an event that fails every attempt is kept in the queue
    dead_letter_config {
        target_arn = aws_sqs_queue.pipeline_dlq.arn
    }

    # The image has to exist in ECR before the function is created or updated
    depends_on = [aws_iam_role_policy.dlq_send, terraform_data.report_renderer_image]
}

# S3 may only invoke the function for events of the reports bucket of this account
resource "aws_lambda_permission" "report_renderer_s3" {
    statement_id = "AllowReportsBucket"
    action = "lambda:InvokeFunction"
    function_name = aws_lambda_function.report_renderer.function_name
    principal = "s3.amazonaws.com"
    source_arn = aws_s3_bucket.reports.arn
    source_account = data.aws_caller_identity.current.account_id
}

# Daily job: copies each finished day of incidents/ to Parquet and moves the watermark in the api_cache table
resource "aws_lambda_function" "compaction" {
    function_name = "${local.prefix}-compaction"
    role = aws_iam_role.lambda["compaction"].arn
    runtime = local.runtime
    handler = "handler.lambda_handler"
    timeout = 300
    memory_size = 128
    filename = data.archive_file.standalone["compaction"].output_path
    source_code_hash = data.archive_file.standalone["compaction"].output_base64sha256

    logging_config {
        log_format = "Text"
        log_group = aws_cloudwatch_log_group.lambda["compaction"].name
    }

    # Scheduled (async) invocation: a run that fails every attempt is kept in the queue
    dead_letter_config {
        target_arn = aws_sqs_queue.pipeline_dlq.arn
    }

    environment {
        variables = {
            ATHENA_DATABASE = aws_glue_catalog_database.catalog.name
            ATHENA_TABLE = aws_glue_catalog_table.incidents.name
            ATHENA_PARQUET_TABLE = aws_glue_catalog_table.incidents_parquet.name
            ATHENA_WORKGROUP = aws_athena_workgroup.this.name
            PROCESSED_BUCKET_NAME = aws_s3_bucket.processed.bucket
            WATERMARK_TABLE = aws_dynamodb_table.api_cache.name
            WATERMARK_KEY = "compaction#watermark"
        }
    }

    # The role must be allowed to send to the queue before Lambda validates the configuration
    depends_on = [aws_iam_role_policy.dlq_send]
}

resource "aws_lambda_function" "soar_response" {
    function_name = "${local.prefix}-soar-response"
    role = aws_iam_role.lambda["soar_response"].arn
    runtime = local.runtime
    handler = "handler.lambda_handler"
    timeout = 15
    memory_size = 128
    filename = data.archive_file.standalone["soar_response"].output_path
    source_code_hash = data.archive_file.standalone["soar_response"].output_base64sha256

    logging_config {
        log_format = "Text"
        log_group = aws_cloudwatch_log_group.lambda["soar_response"].name
    }

    # Async invocation: an event that fails every attempt is kept in the queue
    dead_letter_config {
        target_arn = aws_sqs_queue.pipeline_dlq.arn
    }

    environment {
        variables = {
            THRESHOLD_TABLE_NAME = aws_dynamodb_table.threshold_tracker.name
        }
    }

    # The role must be allowed to send to the queue before Lambda validates the configuration
    depends_on = [aws_iam_role_policy.dlq_send]
}

# Streams triggers: the function is invoked by DynamoDB, not by EventBridge
resource "aws_lambda_event_source_mapping" "incident_consolidator" {
    event_source_arn = aws_dynamodb_table.threshold_tracker.stream_arn
    function_name = aws_lambda_function.incident_consolidator.arn
    starting_position = "LATEST"
    batch_size = 1

    # Without these two limits a poisoned record is retried until it expires (up to a day) and blocks the shard.
    # After 3 retries the record metadata goes to the dead-letter queue and the stream moves on
    maximum_retry_attempts = 3
    bisect_batch_on_function_error = true

    destination_config {
        on_failure {
            destination_arn = aws_sqs_queue.pipeline_dlq.arn
        }
    }

    # Only real TTL expirations: removals done by the DynamoDB service itself
    filter_criteria {
        filter {
            pattern = jsonencode({
                eventName = ["REMOVE"]
                userIdentity = {
                    type = ["Service"]
                    principalId = ["dynamodb.amazonaws.com"]
                }
            })
        }
    }

    # The role must be allowed to read the stream before the mapping is created
    depends_on = [aws_iam_role_policy.incident_consolidator, aws_iam_role_policy.dlq_send]
}

resource "aws_lambda_event_source_mapping" "incident_exporter" {
    event_source_arn = aws_dynamodb_table.incident_reports.stream_arn
    function_name = aws_lambda_function.incident_exporter.arn
    starting_position = "LATEST"
    batch_size = 100

    # Same as the consolidator mapping: bisecting isolates the one record that fails inside a batch of 100
    maximum_retry_attempts = 3
    bisect_batch_on_function_error = true

    destination_config {
        on_failure {
            destination_arn = aws_sqs_queue.pipeline_dlq.arn
        }
    }

    depends_on = [aws_iam_role_policy.incident_exporter, aws_iam_role_policy.dlq_send]
}

# Async invocations (EventBridge, the detection function calling SOAR). An event that fails every attempt goes to
# the dead-letter queue set on each function (one message per failure, with the error in its attributes).
# Detection gets no retries: it swallows its own errors, so it only fails on a timeout or crash, possibly after
# the tracker update, and a retry would add the same score twice
resource "aws_lambda_function_event_invoke_config" "async" {
    for_each = {
        detection = 0
        baseline_updater = 2
        soar_response = 2
        weekly_summary = 2
        report_renderer = 2
    }
    function_name = "${local.prefix}-${replace(each.key, "_", "-")}"
    maximum_retry_attempts = each.value

    depends_on = [
        aws_lambda_function.detection,
        aws_lambda_function.baseline_updater,
        aws_lambda_function.soar_response,
        aws_lambda_function.weekly_summary,
        aws_lambda_function.report_renderer,
        aws_iam_role_policy.dlq_send
    ]
}

resource "aws_lambda_function" "api" {
    # checkov:skip=CKV_AWS_116:Invoked synchronously by API Gateway, the caller gets the error and decides to retry. A DLQ only applies to asynchronous invocations
    for_each = local.functions_api
    function_name = "${local.prefix}-api-${each.key}"
    role = aws_iam_role.lambda["api_${each.key}"].arn
    runtime = local.runtime
    handler = "handler.lambda_handler"
    timeout = local.api_function_timeout[each.key]
    memory_size = 128
    filename = data.archive_file.api[each.key].output_path
    source_code_hash = data.archive_file.api[each.key].output_base64sha256

    logging_config {
        log_format = "Text"
        log_group = aws_cloudwatch_log_group.lambda["api-${each.key}"].name
    }

    dynamic "environment" {
        for_each = length(local.api_function_env[each.key]) > 0 ? [1] : []
        content {
            variables = local.api_function_env[each.key]
        }
    }

    depends_on = [
        aws_iam_role_policy.api_incidents,
        aws_iam_role_policy.api_stats,
        aws_iam_role_policy.api_analytics,
        aws_iam_role_policy.api_actions,
        aws_iam_role_policy.api_system,
        aws_iam_role_policy.api_reports
    ]
}
