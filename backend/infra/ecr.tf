# Image of the report renderer (Lambda container image). Built by CodeBuild, see codebuild.tf
resource "aws_ecr_repository" "report_renderer" {
    # checkov:skip=CKV_AWS_136:DEBT for 1.1, the repository is encrypted with AES256 (an AWS owned key); a CMK is planned together with the other CMK work. The image holds only code, no data
    name = "${local.prefix}-report-renderer"
    image_tag_mutability = "IMMUTABLE"
    # So terraform destroy works even with images inside; the image can always be built again
    force_delete = true

    image_scanning_configuration {
        scan_on_push = true
    }

    encryption_configuration {
        encryption_type = "AES256"
    }
}

# Every build has its own tag (a hash of the sources), so old images pile up. The function only needs the newest one
resource "aws_ecr_lifecycle_policy" "report_renderer" {
    repository = aws_ecr_repository.report_renderer.name

    policy = jsonencode({
        rules = [{
            rulePriority = 1
            description = "Keep the last 3 images"
            selection = {
                tagStatus = "any"
                countType = "imageCountMoreThan"
                countNumber = 3
            }
            action = {
                type = "expire"
            }
        }]
    })
}

# Lets the Lambda service pull the image of this one function (needed when the function is updated or cold started
# after a long time, not only when it is created)
data "aws_iam_policy_document" "report_renderer_repo" {
    statement {
        sid = "AllowLambdaToPull"
        actions = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]

        principals {
            type = "Service"
            identifiers = ["lambda.amazonaws.com"]
        }

        condition {
            test = "StringLike"
            variable = "aws:sourceArn"
            values = ["arn:aws:lambda:${var.aws_region}:${data.aws_caller_identity.current.account_id}:function:${local.prefix}-report-renderer"]
        }
    }
}

resource "aws_ecr_repository_policy" "report_renderer" {
    repository = aws_ecr_repository.report_renderer.name
    policy = data.aws_iam_policy_document.report_renderer_repo.json
}
