locals {
    data_buckets = {
        raw = aws_s3_bucket.raw.id
        processed = aws_s3_bucket.processed.id
        athena_results = aws_s3_bucket.athena_results.id
        frontend = aws_s3_bucket.frontend.id
        reports = aws_s3_bucket.reports.id
    }
}

data "aws_caller_identity" "current" {}

resource "aws_s3_bucket" "raw" {
    bucket = "${local.prefix}-incident-data-raw-${data.aws_caller_identity.current.account_id}"
}

resource "aws_s3_bucket" "processed" {
    bucket = "${local.prefix}-incident-data-processed-${data.aws_caller_identity.current.account_id}"
}

resource "aws_s3_bucket" "athena_results" {
    bucket = "${local.prefix}-athena-query-results-${data.aws_caller_identity.current.account_id}"
    # Only temporary query results (they expire in 30 days), so terraform destroy can remove it with them.
    # raw and processed hold incident data and are deliberately not destroyed with objects inside
    force_destroy = true
}

# Weekly report data and PDFs (reports/) and the source zip of the renderer image (build-src/). Everything in it can
# be generated again (reports from the incidents, the zip from the repository), so terraform destroy removes it with its objects
resource "aws_s3_bucket" "reports" {
    # checkov:skip=CKV_AWS_21:Derived and regenerable data (reports come from the incidents, the build zip from the repository), versioning would only add cost
    bucket = "${local.prefix}-reports-${data.aws_caller_identity.current.account_id}"
    force_destroy = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
    for_each = local.data_buckets
    bucket = each.value

    rule {
        apply_server_side_encryption_by_default {
            sse_algorithm = "AES256"
        }
    }
}

resource "aws_s3_bucket_public_access_block" "this" {
    for_each = local.data_buckets
    bucket = each.value

    block_public_acls = true
    ignore_public_acls = true
    block_public_policy = true
    restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "athena_results" {
    bucket = aws_s3_bucket.athena_results.id

    rule {
        id = "expire-query-results"
        status = "Enabled"

        filter {}

        expiration {
            days = 30
        }

        abort_incomplete_multipart_upload {
            days_after_initiation = 7
        }
    }
}

# The other buckets keep their data forever, the only rule is to clean up abandoned multipart uploads
resource "aws_s3_bucket_lifecycle_configuration" "data" {
    for_each = { for name, id in local.data_buckets : name => id if !contains(["athena_results", "reports"], name) }
    bucket = each.value

    rule {
        id = "abort-incomplete-multipart-uploads"
        status = "Enabled"

        filter {}

        abort_incomplete_multipart_upload {
            days_after_initiation = 7
        }
    }
}

resource "aws_s3_bucket_lifecycle_configuration" "reports" {
    bucket = aws_s3_bucket.reports.id

    rule {
        id = "expire-reports"
        status = "Enabled"

        filter {
            prefix = "reports/"
        }

        expiration {
            days = 365
        }
    }

    rule {
        id = "expire-build-sources"
        status = "Enabled"

        filter {
            prefix = "build-src/"
        }

        expiration {
            days = 30
        }
    }

    rule {
        id = "abort-incomplete-multipart-uploads"
        status = "Enabled"

        filter {}

        abort_incomplete_multipart_upload {
            days_after_initiation = 7
        }
    }
}

# Only HTTPS, like the frontend bucket. Access itself is granted by the IAM roles, so no allow statement is needed
data "aws_iam_policy_document" "reports_bucket" {
    statement {
        sid = "DenyInsecureTransport"
        effect = "Deny"
        actions = ["s3:*"]
        resources = [aws_s3_bucket.reports.arn, "${aws_s3_bucket.reports.arn}/*"]

        principals {
            type = "*"
            identifiers = ["*"]
        }

        condition {
            test = "Bool"
            variable = "aws:SecureTransport"
            values = ["false"]
        }
    }
}

resource "aws_s3_bucket_policy" "reports" {
    bucket = aws_s3_bucket.reports.id
    policy = data.aws_iam_policy_document.reports_bucket.json

    # S3 rejects a policy applied while the public access block is still being set up
    depends_on = [aws_s3_bucket_public_access_block.this]
}

# A new report.json (written by weekly_summary) starts the renderer, which writes report.pdf next to it.
# The PDF has another suffix, so it does not trigger the function again
resource "aws_s3_bucket_notification" "reports" {
    bucket = aws_s3_bucket.reports.id

    lambda_function {
        lambda_function_arn = aws_lambda_function.report_renderer.arn
        events = ["s3:ObjectCreated:*"]
        filter_prefix = "reports/"
        filter_suffix = "report.json"
    }

    # S3 checks that it may invoke the function when the notification is created
    depends_on = [aws_lambda_permission.report_renderer_s3]
}
