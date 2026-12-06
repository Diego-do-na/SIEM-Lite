# Builds the container image of the report renderer inside AWS, so the machine that runs Terraform needs no Docker.
# Flow: zip the sources -> upload to the reports bucket -> start a CodeBuild build -> wait for it -> create the Lambda.
# The build only runs when the sources change (the image tag is a hash of the zip)
locals {
    report_renderer_dir = "${path.module}/../functions/pipeline/report_renderer"
    report_renderer_files = setunion(
        fileset(local.report_renderer_dir, "Dockerfile"),
        fileset(local.report_renderer_dir, "*.py"),
        fileset(local.report_renderer_dir, "template/*")
    )
    # First 12 characters of the SHA-256 of the zip: the same sources always give the same tag
    report_renderer_tag = substr(data.archive_file.report_renderer_src.output_sha256, 0, 12)
    report_renderer_source_key = "build-src/report-renderer-${local.report_renderer_tag}.zip"
}

# Build context of the image: the renderer folder at the root of the zip and the shared package next to it
data "archive_file" "report_renderer_src" {
    type = "zip"
    output_path = "${path.module}/build/report_renderer_src.zip"

    dynamic "source" {
        for_each = local.report_renderer_files
        content {
            content = file("${local.report_renderer_dir}/${source.value}")
            filename = source.value
        }
    }

    dynamic "source" {
        for_each = fileset("${path.module}/../shared", "*.py")
        content {
            content = file("${path.module}/../shared/${source.value}")
            filename = "shared/${source.value}"
        }
    }
}

resource "aws_s3_object" "report_renderer_src" {
    bucket = aws_s3_bucket.reports.id
    key = local.report_renderer_source_key
    source = data.archive_file.report_renderer_src.output_path
    etag = data.archive_file.report_renderer_src.output_md5
}

resource "aws_codebuild_project" "report_renderer" {
    # checkov:skip=CKV_AWS_316:Privileged mode is required to run the Docker daemon that builds the image. The build only reads the zip of this repository and can write only to its own ECR repository
    # checkov:skip=CKV_AWS_147:DEBT for 1.1, the project is encrypted with an AWS managed key; a CMK is planned together with the other CMK work. Only a source zip and build logs pass through it
    name = "${local.prefix}-report-renderer"
    description = "Builds the container image of the weekly report renderer"
    service_role = aws_iam_role.report_image_build.arn
    build_timeout = 30

    source {
        type = "S3"
        location = "${aws_s3_bucket.reports.bucket}/${local.report_renderer_source_key}"
        buildspec = <<-EOT
            version: 0.2
            phases:
              build:
                commands:
                  - aws ecr get-login-password --region $AWS_REGION | docker login --username AWS --password-stdin $(echo $REPO | cut -d/ -f1)
                  - docker build --provenance=false --platform linux/arm64 -t $REPO:$TAG .
                  - docker push $REPO:$TAG
        EOT
    }

    artifacts {
        type = "NO_ARTIFACTS"
    }

    environment {
        type = "ARM_CONTAINER"
        compute_type = "BUILD_GENERAL1_SMALL"
        image = "aws/codebuild/amazonlinux-aarch64-standard:3.0"
        image_pull_credentials_type = "CODEBUILD"
        privileged_mode = true

        # Defaults for a manual run from the console; the script that Terraform calls overrides both on every build
        environment_variable {
            name = "REPO"
            value = aws_ecr_repository.report_renderer.repository_url
        }

        environment_variable {
            name = "TAG"
            value = local.report_renderer_tag
        }
    }

    logs_config {
        cloudwatch_logs {
            status = "ENABLED"
            group_name = aws_cloudwatch_log_group.report_image_build.name
            stream_name = "build"
        }
    }

    depends_on = [aws_iam_role_policy.report_image_build]
}

# Starts the build and waits for it (scripts/build-report-image.sh, needs only the AWS CLI). It runs again only when the tag
# changes, and the script itself does nothing if the tag is already in ECR
resource "terraform_data" "report_renderer_image" {
    triggers_replace = [local.report_renderer_tag]

    provisioner "local-exec" {
        command = "bash '${path.module}/../../scripts/build-report-image.sh' '${aws_codebuild_project.report_renderer.name}' '${aws_s3_bucket.reports.bucket}/${local.report_renderer_source_key}' '${aws_ecr_repository.report_renderer.repository_url}' '${local.report_renderer_tag}' '${var.aws_region}'"

        environment = {
            AWS_PAGER = ""
        }
    }

    depends_on = [aws_s3_object.report_renderer_src, aws_ecr_lifecycle_policy.report_renderer]
}
