#!/usr/bin/env bash
# Compacts a range of days from incidents/ (JSON) into parquet/ by invoking the compaction Lambda.
# Re-running a day is safe: the function deletes parquet/day=D/ before writing it again.
# The Lambda stops early when it runs low on time, so this script calls it again until the range is done.
# Usage (from backend/infra):  ../../scripts/compact-backfill.sh [FROM] [TO]      dates are YYYY-MM-DD (UTC)
#   no arguments: continue from the watermark up to yesterday (same as the daily schedule)
#   TO is capped at yesterday by the function; the watermark never moves backwards
set -euo pipefail
export AWS_PAGER=""   # the AWS CLI v2 pager would wait for a key press

REGION="${AWS_REGION:-us-west-2}"
FROM="${1:-}"
TO="${2:-}"
FN=$(terraform output -json lambda_functions | python3 -c 'import json,sys; print(json.load(sys.stdin)["compaction"])')
OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT

while true; do
  PAYLOAD=$(FROM="$FROM" TO="$TO" python3 -c 'import json,os; print(json.dumps({k: os.environ[v] for k, v in (("from", "FROM"), ("to", "TO")) if os.environ[v]}))')
  echo "invoking $FN with $PAYLOAD"
  aws lambda invoke --region "$REGION" --function-name "$FN" --cli-binary-format raw-in-base64-out \
    --cli-read-timeout 330 --payload "$PAYLOAD" "$OUT" >/dev/null
  cat "$OUT"; echo
  # A function error comes back as {"errorMessage": ...}: stop instead of looping
  if python3 -c 'import json,sys; sys.exit(0 if "errorMessage" in json.load(open(sys.argv[1])) else 1)' "$OUT"; then
    echo "the compaction function failed, see its CloudWatch logs" >&2
    exit 1
  fi
  NEXT=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("nextFrom") or "")' "$OUT")
  [ -z "$NEXT" ] && break
  FROM="$NEXT"
done
echo "done"
