#!/usr/bin/env bash
# Builds the report renderer image in AWS (CodeBuild) and waits for it. Terraform runs this once per new image tag
# (terraform_data.report_renderer_image), so the machine that runs Terraform needs only the AWS CLI, no Docker.
# Usage: build-report-image.sh PROJECT_NAME SOURCE_LOCATION REPO_URL TAG REGION
#   SOURCE_LOCATION is "bucket/key" of the source zip. Does nothing if REPO_URL:TAG already exists in ECR.
set -eu
export AWS_PAGER=""   # the AWS CLI v2 pager would wait for a key press

if [ "$#" -ne 5 ]; then
    echo "Usage: $0 PROJECT_NAME SOURCE_LOCATION REPO_URL TAG REGION" >&2
    exit 2
fi
PROJECT="$1"
SOURCE="$2"
REPO_URL="$3"
TAG="$4"
REGION="$5"

# aws-cli v2 is needed for the commands below; fail early with a clear message
if ! command -v aws >/dev/null 2>&1; then
    echo "The AWS CLI is required (https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html)" >&2
    exit 1
fi

REPO_NAME="${REPO_URL#*/}"

if aws ecr describe-images --region "$REGION" --repository-name "$REPO_NAME" --image-ids "imageTag=$TAG" >/dev/null 2>&1; then
    echo "Image $REPO_NAME:$TAG is already in ECR, skipping the build"
    exit 0
fi

echo "Starting the CodeBuild build for $REPO_NAME:$TAG (usually 5-10 minutes)"
BUILD_ID=$(aws codebuild start-build \
    --region "$REGION" \
    --project-name "$PROJECT" \
    --source-type-override S3 \
    --source-location-override "$SOURCE" \
    --environment-variables-override "name=REPO,value=$REPO_URL,type=PLAINTEXT" "name=TAG,value=$TAG,type=PLAINTEXT" \
    --query 'build.id' --output text)
echo "Build id: $BUILD_ID"

# Polls every 15 seconds; the project itself stops a build after 30 minutes, this is only a safety net
WAITED=0
while [ "$WAITED" -le 2400 ]; do
    sleep 15
    WAITED=$((WAITED + 15))
    STATUS=$(aws codebuild batch-get-builds --region "$REGION" --ids "$BUILD_ID" --query 'builds[0].buildStatus' --output text)
    case "$STATUS" in
        SUCCEEDED)
            echo "Build succeeded after about $WAITED seconds"
            exit 0
            ;;
        FAILED|FAULT|STOPPED|TIMED_OUT)
            echo "Build ended with status $STATUS" >&2
            LOGS=$(aws codebuild batch-get-builds --region "$REGION" --ids "$BUILD_ID" --query 'builds[0].logs.deepLink' --output text || true)
            echo "Build log: $LOGS" >&2
            exit 1
            ;;
        *)
            echo "  $STATUS (${WAITED}s)"
            ;;
    esac
done

echo "Gave up waiting for build $BUILD_ID" >&2
exit 1
