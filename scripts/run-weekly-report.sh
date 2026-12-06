#!/usr/bin/env bash
# Runs the weekly summary now (the same function EventBridge starts on Sundays 07:00 UTC) and waits for the PDF.
# The function writes reports/<date>/report.json, which starts the renderer that writes report.pdf next to it.
# Usage (from backend/infra):  ../../scripts/run-weekly-report.sh
set -euo pipefail
export AWS_PAGER=""   # the AWS CLI v2 pager would wait for a key press

REGION="${AWS_REGION:-us-west-2}"
FUNCTION=$(terraform output -json lambda_functions | python3 -c 'import json,sys; print(json.load(sys.stdin)["weekly_summary"])')
BUCKET=$(terraform output -raw reports_bucket)
DATE=$(date -u +%Y-%m-%d)
KEY="reports/$DATE/report.pdf"

echo "Invoking $FUNCTION in $REGION (this also sends the weekly e-mail)"
OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT
aws lambda invoke --region "$REGION" --function-name "$FUNCTION" --cli-read-timeout 120 "$OUT" >/dev/null
cat "$OUT"; echo

# The renderer is started by S3 and takes a few seconds (a cold start of the image is the slowest part)
echo "Waiting up to 3 minutes for s3://$BUCKET/$KEY"
for _ in $(seq 1 36); do
    if aws s3api head-object --region "$REGION" --bucket "$BUCKET" --key "$KEY" >/dev/null 2>&1; then
        echo "PDF ready: s3://$BUCKET/$KEY"
        echo "Open it in the dashboard under Reports, or: aws s3 cp s3://$BUCKET/$KEY ."
        exit 0
    fi
    sleep 5
done

echo "The PDF did not appear. Check the logs of the renderer and the dead-letter queue (see docs/testing.md)." >&2
exit 1
