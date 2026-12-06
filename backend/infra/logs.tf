# Lambda creates /aws/lambda/<name> by itself the first time a function runs, with no expiry and outside
# Terraform. These groups use another name and the functions are pointed at them (logging_config), so
# Terraform owns them without importing anything and the logs stop growing forever
locals {
    lambda_log_groups = toset(concat(
        tolist(local.functions_with_shared),
        tolist(local.functions_standalone),
        ["report_renderer"],
        [for name in local.functions_api : "api-${name}"]
    ))
}

resource "aws_cloudwatch_log_group" "lambda" {
    for_each = local.lambda_log_groups
    name = "/siem-lite/${local.prefix}/${each.key}"
    retention_in_days = var.log_retention_days
}

# Build output of the renderer image (CodeBuild writes here, see codebuild.tf)
resource "aws_cloudwatch_log_group" "report_image_build" {
    name = "/siem-lite/${local.prefix}/report-image-build"
    retention_in_days = var.log_retention_days
}
