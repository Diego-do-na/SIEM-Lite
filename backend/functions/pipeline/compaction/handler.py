import os
import time
import logging
from datetime import date, datetime, timedelta, timezone

import boto3
from botocore.exceptions import ClientError

athena = boto3.client('athena')
s3 = boto3.client('s3')
cache_table = boto3.resource('dynamodb').Table(os.environ['WATERMARK_TABLE'])

logger = logging.getLogger()
logger.setLevel(logging.INFO)

ATHENA_DATABASE = os.environ['ATHENA_DATABASE']
JSON_TABLE = os.environ['ATHENA_TABLE']
PARQUET_TABLE = os.environ['ATHENA_PARQUET_TABLE']
ATHENA_WORKGROUP = os.environ['ATHENA_WORKGROUP']
PROCESSED_BUCKET = os.environ['PROCESSED_BUCKET_NAME']
WATERMARK_KEY = os.environ['WATERMARK_KEY']

# The Parquet table location in Terraform must match this prefix
PARQUET_PREFIX = 'parquet'

# Same order as the columns of both tables. The partition column goes last in INSERT ... SELECT
COLUMNS = (
    'incidentid', 'severity', 'globalscore', 'useridentity', 'sourceipaddress', '"timestamp"', 'firstseen',
    'lastseen', 'duration', 'mitretechniques', 'actionnames', 'eventcount', 'responsetaken', 'responsesucceeded',
    'hourutc'
)

# First run without a watermark starts here: the analytics API never looks back further than 90 days
INITIAL_LOOKBACK_DAYS = 90
# Stop between two days when less time than this is left; the next scheduled run continues
MIN_REMAINING_SECONDS = 60
# Spare time kept after the last poll of a query, to stop it and return
POLL_MARGIN_SECONDS = 15
POLL_INTERVAL_SECONDS = 2


def today_utc():
    return datetime.now(timezone.utc).date()


def read_watermark():
    item = cache_table.get_item(Key={'cacheKey': WATERMARK_KEY}).get('Item')
    return date.fromisoformat(item['day']) if item else None


def write_watermark(day):
    # No `ttl` attribute on purpose (the table expires items by it), and the condition keeps it from ever moving backwards
    try:
        cache_table.update_item(
            Key={'cacheKey': WATERMARK_KEY},
            UpdateExpression='SET #d = :d, updatedAt = :now',
            ConditionExpression='attribute_not_exists(#d) OR #d < :d',
            ExpressionAttributeNames={'#d': 'day'},
            ExpressionAttributeValues={':d': day.isoformat(), ':now': int(time.time())}
        )
    except ClientError as e:
        if e.response['Error']['Code'] != 'ConditionalCheckFailedException':
            raise


def delete_day_objects(day):
    # Makes a re-run idempotent: INSERT INTO appends, so the day must be empty first
    prefix = f'{PARQUET_PREFIX}/day={day.isoformat()}/'
    deleted = 0
    for page in s3.get_paginator('list_objects_v2').paginate(Bucket=PROCESSED_BUCKET, Prefix=prefix):
        keys = [{'Key': obj['Key']} for obj in page.get('Contents', [])]
        if keys:
            s3.delete_objects(Bucket=PROCESSED_BUCKET, Delete={'Objects': keys, 'Quiet': True})
            deleted += len(keys)
    return deleted


def build_insert(day):
    # Only a date computed here reaches the SQL text; the literal `day` predicate prunes the source partitions
    columns = ', '.join(COLUMNS)
    return (
        f'INSERT INTO {PARQUET_TABLE} SELECT {columns}, day '
        f"FROM {JSON_TABLE} WHERE day = '{day.isoformat()}'"
    )


def run_insert(query, max_wait_seconds):
    execution_id = athena.start_query_execution(
        QueryString=query,
        WorkGroup=ATHENA_WORKGROUP,
        QueryExecutionContext={'Database': ATHENA_DATABASE}
    )['QueryExecutionId']

    deadline = time.monotonic() + max_wait_seconds
    while time.monotonic() < deadline:
        status = athena.get_query_execution(QueryExecutionId=execution_id)['QueryExecution']['Status']
        if status['State'] == 'SUCCEEDED':
            return
        if status['State'] in ('FAILED', 'CANCELLED'):
            raise RuntimeError(f"Athena query {status['State']}: {status.get('StateChangeReason', 'unknown')}")
        time.sleep(POLL_INTERVAL_SECONDS)

    # Do not leave it running (and billing) after giving up
    try:
        athena.stop_query_execution(QueryExecutionId=execution_id)
    except Exception:
        logger.warning('Could not stop the Athena query')
    raise TimeoutError('Athena query did not complete in time')


def compact_day(day, max_wait_seconds):
    deleted = delete_day_objects(day)
    run_insert(build_insert(day), max_wait_seconds)
    return deleted


def parse_day(value, name):
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        raise ValueError(f"'{name}' must be a date like YYYY-MM-DD")


def plan_range(event, watermark, today):
    # Returns (first day, last day). Today is never compacted: the day is still receiving incidents
    event = event or {}
    yesterday = today - timedelta(days=1)
    default_first = watermark + timedelta(days=1) if watermark else today - timedelta(days=INITIAL_LOOKBACK_DAYS)
    first = parse_day(event['from'], 'from') if 'from' in event else default_first
    last = min(parse_day(event['to'], 'to'), yesterday) if 'to' in event else yesterday
    return first, last


def can_advance(day, watermark, today):
    # The watermark claims "every day up to here is in Parquet", so it only moves over a contiguous run.
    # Without a watermark, the first day of the analytics window starts the run; a backfill of a later
    # range compacts its days but must not claim the days before it
    if watermark is None:
        return day <= today - timedelta(days=INITIAL_LOOKBACK_DAYS)
    return day == watermark + timedelta(days=1)


def lambda_handler(event, context):
    today = today_utc()
    watermark = read_watermark()
    first, last = plan_range(event, watermark, today)

    compacted = 0
    day = first
    stopped_early = False
    while day <= last:
        remaining = context.get_remaining_time_in_millis() / 1000
        if remaining < MIN_REMAINING_SECONDS:
            stopped_early = True
            break

        compact_day(day, remaining - POLL_MARGIN_SECONDS)
        compacted += 1
        if can_advance(day, watermark, today):
            write_watermark(day)
            watermark = day
        day += timedelta(days=1)

    logger.info(f'Compacted {compacted} days, stopped early: {stopped_early}')
    return {
        'compacted': compacted,
        'watermark': watermark.isoformat() if watermark else None,
        'stoppedEarly': stopped_early,
        'nextFrom': day.isoformat() if stopped_early else None
    }
