#!/usr/bin/env bash
# Runs the same report (incidents per severity) against the JSON table and the Parquet table for a day range,
# and prints how much Athena scanned and how long the engine took for each. Both queries have a literal `day`
# predicate, like every query of the app. Athena bills by DataScannedInBytes.
# Usage (from backend/infra):  ../../scripts/measure-athena-scan.sh FROM TO      dates are YYYY-MM-DD (UTC)
# Only compare days that are already compacted (on or before the watermark), or the Parquet side is empty.
set -euo pipefail
export AWS_PAGER=""   # the AWS CLI v2 pager would wait for a key press

if [ $# -ne 2 ]; then
  echo "usage: $0 FROM TO (YYYY-MM-DD)" >&2
  exit 1
fi
FROM="$1"
TO="$2"
for d in "$FROM" "$TO"; do
  [[ "$d" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo "bad date: $d" >&2; exit 1; }
done

REGION="${AWS_REGION:-us-east-2}"
WORKGROUP=$(terraform output -raw athena_workgroup)
DATABASE=$(terraform output -raw athena_database)

measure() {
  local table="$1"
  local sql="SELECT severity, count(*) AS incidents FROM ${table} WHERE day BETWEEN '${FROM}' AND '${TO}' GROUP BY 1 ORDER BY 1"
  local id state
  id=$(aws athena start-query-execution --region "$REGION" --work-group "$WORKGROUP" \
    --query-execution-context "Database=${DATABASE}" --query-string "$sql" --query 'QueryExecutionId' --output text)
  while true; do
    state=$(aws athena get-query-execution --region "$REGION" --query-execution-id "$id" --query 'QueryExecution.Status.State' --output text)
    case "$state" in
      SUCCEEDED) break ;;
      FAILED|CANCELLED) echo "$table: query $state" >&2; return 1 ;;
    esac
    sleep 1
  done
  aws athena get-query-execution --region "$REGION" --query-execution-id "$id" \
    --query 'QueryExecution.Statistics.[DataScannedInBytes,EngineExecutionTimeInMillis]' --output text |
    awk -v t="$table" '{printf "%-18s scanned %10d bytes   engine time %6d ms\n", t, $1, $2}'
}

echo "range ${FROM} .. ${TO}"
measure incidents
measure incidents_parquet
