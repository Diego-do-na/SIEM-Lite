# CloudWatch alarms of the query path. CloudWatch cannot publish to a topic encrypted with the AWS managed key
# (alias/aws/sns), so the alarms use their own topic instead of the incident alerts topic
resource "aws_sns_topic" "ops" {
    # checkov:skip=CKV_AWS_26:CloudWatch alarms cannot publish to a topic encrypted with an AWS managed key, and a CMK is DEBT for 1.1. The messages only carry alarm names and counters
    name = "${local.prefix}-ops-alarms"
}

resource "aws_sns_topic_subscription" "ops_email" {
    topic_arn = aws_sns_topic.ops.arn
    protocol = "email"
    endpoint = var.alert_email
}

# Server errors of the API, the handlers return 500 on any unexpected exception
resource "aws_cloudwatch_metric_alarm" "api_5xx" {
    alarm_name = "${local.prefix}-api-5xx"
    alarm_description = "The API returned 5XX errors"
    namespace = "AWS/ApiGateway"
    metric_name = "5xx"
    dimensions = {
        ApiId = aws_apigatewayv2_api.this.id
        Stage = aws_apigatewayv2_stage.default.name
    }
    statistic = "Sum"
    period = 300
    evaluation_periods = 1
    threshold = 1
    comparison_operator = "GreaterThanOrEqualToThreshold"
    treat_missing_data = "notBreaching"
    alarm_actions = [aws_sns_topic.ops.arn]
}

# A burst of 4XX is someone scanning the API or a broken client (401 without token, 400 bad input, 429 throttled)
resource "aws_cloudwatch_metric_alarm" "api_4xx" {
    alarm_name = "${local.prefix}-api-4xx"
    alarm_description = "Unusually many 4XX responses from the API"
    namespace = "AWS/ApiGateway"
    metric_name = "4xx"
    dimensions = {
        ApiId = aws_apigatewayv2_api.this.id
        Stage = aws_apigatewayv2_stage.default.name
    }
    statistic = "Sum"
    period = 300
    evaluation_periods = 1
    threshold = 100
    comparison_operator = "GreaterThanOrEqualToThreshold"
    treat_missing_data = "notBreaching"
    alarm_actions = [aws_sns_topic.ops.arn]
}

# Crashes and timeouts never reach the handler's own error response, so they only show here
resource "aws_cloudwatch_metric_alarm" "api_lambda_errors" {
    for_each = aws_lambda_function.api
    alarm_name = "${local.prefix}-${each.key}-lambda-errors"
    alarm_description = "The ${each.key} API function failed"
    namespace = "AWS/Lambda"
    metric_name = "Errors"
    dimensions = {
        FunctionName = each.value.function_name
    }
    statistic = "Sum"
    period = 300
    evaluation_periods = 1
    threshold = 1
    comparison_operator = "GreaterThanOrEqualToThreshold"
    treat_missing_data = "notBreaching"
    alarm_actions = [aws_sns_topic.ops.arn]
}

# The pipeline handlers catch their own errors (a retry would double-count scores), so the built-in
# Lambda Errors metric never fires for them. They print a PipelineErrors metric instead
# (CloudWatch Embedded Metric Format, see backend/shared/metrics.py)
resource "aws_cloudwatch_metric_alarm" "pipeline_errors" {
    for_each = toset(["detection", "baseline_updater", "incident_consolidator", "incident_exporter", "soar_response", "weekly_summary"])
    alarm_name = "${local.prefix}-${replace(each.key, "_", "-")}-pipeline-errors"
    alarm_description = "The ${each.key} function caught an error and kept going"
    namespace = "SIEMLite"
    metric_name = "PipelineErrors"
    dimensions = {
        Function = each.key
    }
    statistic = "Sum"
    period = 300
    evaluation_periods = 1
    threshold = 1
    comparison_operator = "GreaterThanOrEqualToThreshold"
    treat_missing_data = "notBreaching"
    alarm_actions = [aws_sns_topic.ops.arn]
}

# The compaction job runs unattended once a day; a failed or timed out run leaves the watermark where it was
# (the next run retries), but the dashboards slowly lose the Parquet speedup, so it should not go unnoticed
resource "aws_cloudwatch_metric_alarm" "compaction_errors" {
    alarm_name = "${local.prefix}-compaction-errors"
    alarm_description = "The daily Parquet compaction failed"
    namespace = "AWS/Lambda"
    metric_name = "Errors"
    dimensions = {
        FunctionName = aws_lambda_function.compaction.function_name
    }
    statistic = "Sum"
    period = 86400
    evaluation_periods = 1
    threshold = 1
    comparison_operator = "GreaterThanOrEqualToThreshold"
    treat_missing_data = "notBreaching"
    alarm_actions = [aws_sns_topic.ops.arn]
}

# The renderer re-raises its errors (a failed render is retried twice, then goes to the dead-letter queue), so the
# built-in Errors metric is the right signal. A week without a PDF should not go unnoticed
resource "aws_cloudwatch_metric_alarm" "report_renderer_errors" {
    alarm_name = "${local.prefix}-report-renderer-errors"
    alarm_description = "The weekly report PDF could not be rendered"
    namespace = "AWS/Lambda"
    metric_name = "Errors"
    dimensions = {
        FunctionName = aws_lambda_function.report_renderer.function_name
    }
    statistic = "Sum"
    period = 86400
    evaluation_periods = 1
    threshold = 1
    comparison_operator = "GreaterThanOrEqualToThreshold"
    treat_missing_data = "notBreaching"
    alarm_actions = [aws_sns_topic.ops.arn]
}

# Anything in the dead-letter queue is an event the pipeline gave up on: it needs a human to look at it
resource "aws_cloudwatch_metric_alarm" "pipeline_dlq" {
    alarm_name = "${local.prefix}-pipeline-dlq-not-empty"
    alarm_description = "The pipeline dead-letter queue has messages: an event failed every retry"
    namespace = "AWS/SQS"
    metric_name = "ApproximateNumberOfMessagesVisible"
    dimensions = {
        QueueName = aws_sqs_queue.pipeline_dlq.name
    }
    statistic = "Maximum"
    period = 300
    evaluation_periods = 1
    threshold = 0
    comparison_operator = "GreaterThanThreshold"
    treat_missing_data = "notBreaching"
    alarm_actions = [aws_sns_topic.ops.arn]
}
