import os
import json
import time
import logging
from datetime import date, datetime, timedelta, timezone

import boto3

from shared import api_utils as api
from shared import incident_query

logger = logging.getLogger()
logger.setLevel(logging.INFO)

cloudwatch = boto3.client('cloudwatch')
sqs = boto3.client('sqs')
cache_table = boto3.resource('dynamodb').Table(os.environ['CACHE_TABLE_NAME'])

PREFIX = os.environ['PREFIX']
DLQ_URL = os.environ['DLQ_URL']

# Values of the `Function` dimension of SIEMLite/PipelineErrors (see shared/metrics.py and alarms.tf)
PIPELINE_FUNCTIONS = ('detection', 'baseline_updater', 'incident_consolidator', 'incident_exporter', 'soar_response')
ALARM_STATES = ('OK', 'ALARM', 'INSUFFICIENT_DATA')
MAX_REASON_LENGTH = 200

CACHE_KEY = 'system-health'
# The dashboard polls this page; one real set of AWS calls per minute is plenty
CACHE_SECONDS = 60
CACHE_TTL_SECONDS = 3600

UNAVAILABLE = {'error': 'unavailable'}


def alarms_section(now):
    alarms = []
    counts = {state: 0 for state in ALARM_STATES}
    paginator = cloudwatch.get_paginator('describe_alarms')
    for page in paginator.paginate(AlarmNamePrefix=f"{PREFIX}-"):
        for alarm in page['MetricAlarms']:
            state = alarm['StateValue']
            counts[state] = counts.get(state, 0) + 1
            alarms.append({
                'name': alarm['AlarmName'],
                'state': state,
                'reason': (alarm.get('StateReason') or '')[:MAX_REASON_LENGTH],
                'updatedAt': int(alarm['StateUpdatedTimestamp'].timestamp())
            })
    # Alarms that need attention first
    order = {'ALARM': 0, 'INSUFFICIENT_DATA': 1, 'OK': 2}
    alarms.sort(key=lambda a: (order.get(a['state'], 3), a['name']))
    return {'counts': counts, 'alarms': alarms}


def dlq_section(now):
    # The age of the oldest message is only in a CloudWatch metric, so it is left out to keep this one call
    attributes = sqs.get_queue_attributes(QueueUrl=DLQ_URL, AttributeNames=['ApproximateNumberOfMessages'])['Attributes']
    return {'messages': int(attributes['ApproximateNumberOfMessages'])}


def pipeline_errors_section(now):
    # One GetMetricData call for all functions. Hourly points are summed here, so the answer does not
    # depend on how CloudWatch aligns a 24 hour period
    queries = [{
        'Id': f"m_{name}",
        'MetricStat': {
            'Metric': {'Namespace': 'SIEMLite', 'MetricName': 'PipelineErrors', 'Dimensions': [{'Name': 'Function', 'Value': name}]},
            'Period': 3600,
            'Stat': 'Sum'
        },
        'ReturnData': True
    } for name in PIPELINE_FUNCTIONS]

    totals = {name: 0 for name in PIPELINE_FUNCTIONS}
    kwargs = {
        'MetricDataQueries': queries,
        'StartTime': datetime.fromtimestamp(now - 24 * 3600, tz=timezone.utc),
        'EndTime': datetime.fromtimestamp(now, tz=timezone.utc)
    }
    while True:
        result = cloudwatch.get_metric_data(**kwargs)
        for series in result['MetricDataResults']:
            name = series['Id'][len('m_'):]
            if name in totals:
                totals[name] += int(sum(series['Values']))
        if not result.get('NextToken'):
            return totals
        kwargs['NextToken'] = result['NextToken']


def compaction_section(now):
    # Read directly (not with incident_query.get_watermark) because that one hides failures,
    # and here a failed read must show as "unavailable", not as "no watermark"
    item = cache_table.get_item(Key={'cacheKey': incident_query.WATERMARK_KEY}).get('Item')
    if not item:
        return {'watermark': None, 'daysBehind': None}
    watermark = date.fromisoformat(item['day'])
    yesterday = incident_query.to_day(now) - timedelta(days=1)
    return {'watermark': watermark.isoformat(), 'daysBehind': max(0, (yesterday - watermark).days)}


def collect(now):
    sections = {
        'alarms': alarms_section,
        'dlq': dlq_section,
        'pipelineErrors24h': pipeline_errors_section,
        'compaction': compaction_section
    }
    body = {}
    for name, build in sections.items():
        try:
            body[name] = build(now)
        except Exception as e:
            # Only the error type: messages from AWS can carry ARNs or account ids
            logger.warning(f"System health section failed: section={name}, error={type(e).__name__}")
            body[name] = dict(UNAVAILABLE)
    body['generatedAt'] = now
    return body


def read_cache(now):
    try:
        cached = cache_table.get_item(Key={'cacheKey': CACHE_KEY}).get('Item')
        if cached and now - int(cached['createdAt']) < CACHE_SECONDS:
            return json.loads(cached['payload'])
    except Exception as e:
        logger.warning(f"System health cache read failed: error={type(e).__name__}")
    return None


def write_cache(now, body):
    try:
        cache_table.put_item(Item={
            'cacheKey': CACHE_KEY,
            'createdAt': now,
            'payload': json.dumps(body),
            'ttl': now + CACHE_TTL_SECONDS
        })
    except Exception as e:
        logger.warning(f"System health cache write failed: error={type(e).__name__}")


def lambda_handler(event, context):
    try:
        now = int(time.time())
        cached = read_cache(now)
        if cached is not None:
            cached['cached'] = True
            return api.response(200, cached)

        body = collect(now)
        # A section in error is not cached, so a recovery shows up on the next poll instead of a minute later
        if all(body[name] != UNAVAILABLE for name in ('alarms', 'dlq', 'pipelineErrors24h', 'compaction')):
            write_cache(now, body)
        body['cached'] = False
        return api.response(200, body)
    except Exception:
        logger.exception("Error computing system health")
        return api.server_error(context)
