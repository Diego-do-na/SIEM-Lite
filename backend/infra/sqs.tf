# One dead-letter queue for the whole pipeline: an event that still fails after the retries lands here
# instead of being lost. Kept 14 days (the maximum), long enough to notice the alarm and look at it
resource "aws_sqs_queue" "pipeline_dlq" {
    name = "${local.prefix}-pipeline-dlq"
    sqs_managed_sse_enabled = true
    message_retention_seconds = 1209600
}

# EventBridge writes with its own service identity, not with a role, so the queue needs a resource policy.
# Only the rules of this stack can send (aws:SourceArn), nobody else in the account or outside it
data "aws_iam_policy_document" "pipeline_dlq" {
    statement {
        sid = "AllowEventBridgeRules"
        actions = ["sqs:SendMessage"]
        resources = [aws_sqs_queue.pipeline_dlq.arn]
        principals {
            type = "Service"
            identifiers = ["events.amazonaws.com"]
        }
        condition {
            test = "ArnEquals"
            variable = "aws:SourceArn"
            values = [
                aws_cloudwatch_event_rule.config_changes.arn,
                aws_cloudwatch_event_rule.denied_access.arn,
                aws_cloudwatch_event_rule.baseline_feed.arn,
                aws_cloudwatch_event_rule.weekly_summary.arn
            ]
        }
    }
}

resource "aws_sqs_queue_policy" "pipeline_dlq" {
    queue_url = aws_sqs_queue.pipeline_dlq.id
    policy = data.aws_iam_policy_document.pipeline_dlq.json
}
