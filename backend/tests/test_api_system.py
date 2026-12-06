import json
import time
from datetime import datetime, timedelta, timezone

import boto3
import pytest

PREFIX = 'siem-lite-test'


@pytest.fixture
def env(system):
    # Tables and queue exist before each test; the handler is pointed at the queue moto created
    boto3.resource('dynamodb').create_table(
        TableName='api-cache', BillingMode='PAY_PER_REQUEST',
        KeySchema=[{'AttributeName': 'cacheKey', 'KeyType': 'HASH'}],
        AttributeDefinitions=[{'AttributeName': 'cacheKey', 'AttributeType': 'S'}],
    )
    system.DLQ_URL = boto3.client('sqs').create_queue(QueueName=f'{PREFIX}-pipeline-dlq')['QueueUrl']
    return system


def add_alarm(name, state='OK', reason=None):
    cw = boto3.client('cloudwatch')
    cw.put_metric_alarm(
        AlarmName=name, Namespace='SIEMLite', MetricName='PipelineErrors', Statistic='Sum', Period=300,
        EvaluationPeriods=1, Threshold=1, ComparisonOperator='GreaterThanOrEqualToThreshold',
    )
    cw.set_alarm_state(AlarmName=name, StateValue=state, StateReason=reason or f'reason of {name}')


def call(module):
    res = module.lambda_handler({'routeKey': 'GET /system/health'}, None)
    assert res['statusCode'] == 200
    return json.loads(res['body'])


def set_watermark(day):
    boto3.resource('dynamodb').Table('api-cache').put_item(Item={'cacheKey': 'compaction#watermark', 'day': day})


def test_alarms_are_listed_and_counted(env):
    add_alarm(f'{PREFIX}-api-5xx', 'OK')
    add_alarm(f'{PREFIX}-detection-pipeline-errors', 'ALARM', 'x' * 500)
    add_alarm(f'{PREFIX}-compaction-errors', 'INSUFFICIENT_DATA')
    add_alarm('other-stack-alarm', 'ALARM')  # another prefix is not ours

    body = call(env)
    alarms = body['alarms']
    assert alarms['counts'] == {'OK': 1, 'ALARM': 1, 'INSUFFICIENT_DATA': 1}
    assert [a['name'] for a in alarms['alarms']] == [
        f'{PREFIX}-detection-pipeline-errors', f'{PREFIX}-compaction-errors', f'{PREFIX}-api-5xx'
    ]
    first = alarms['alarms'][0]
    assert first['state'] == 'ALARM' and len(first['reason']) == 200
    assert isinstance(first['updatedAt'], int) and first['updatedAt'] > 0
    assert body['generatedAt'] > 0


def test_no_alarms_gives_zero_counts(env):
    assert call(env)['alarms'] == {'counts': {'OK': 0, 'ALARM': 0, 'INSUFFICIENT_DATA': 0}, 'alarms': []}


def test_dlq_message_count(env):
    sqs = boto3.client('sqs')
    for i in range(3):
        sqs.send_message(QueueUrl=env.DLQ_URL, MessageBody=f'event {i}')
    assert call(env)['dlq'] == {'messages': 3}


def test_pipeline_errors_are_summed_per_function(env):
    cw = boto3.client('cloudwatch')
    now = datetime.now(timezone.utc)
    for function, values in {'detection': [2, 3], 'soar_response': [1]}.items():
        for hours_ago, value in zip((1, 2), values):
            cw.put_metric_data(Namespace='SIEMLite', MetricData=[{
                'MetricName': 'PipelineErrors', 'Dimensions': [{'Name': 'Function', 'Value': function}],
                'Timestamp': now - timedelta(hours=hours_ago), 'Value': value, 'Unit': 'Count',
            }])

    errors = call(env)['pipelineErrors24h']
    assert errors == {
        'detection': 5, 'baseline_updater': 0, 'incident_consolidator': 0, 'incident_exporter': 0, 'soar_response': 1
    }


def test_compaction_days_behind(env):
    today = datetime.now(timezone.utc).date()
    set_watermark((today - timedelta(days=4)).isoformat())
    body = call(env)
    # yesterday is 3 days after the watermark
    assert body['compaction'] == {'watermark': (today - timedelta(days=4)).isoformat(), 'daysBehind': 3}


def test_compaction_up_to_date_and_missing(env):
    yesterday = (datetime.now(timezone.utc).date() - timedelta(days=1)).isoformat()
    set_watermark(yesterday)
    assert call(env)['compaction'] == {'watermark': yesterday, 'daysBehind': 0}

    boto3.resource('dynamodb').Table('api-cache').delete_item(Key={'cacheKey': 'compaction#watermark'})
    boto3.resource('dynamodb').Table('api-cache').delete_item(Key={'cacheKey': 'system-health'})
    assert call(env)['compaction'] == {'watermark': None, 'daysBehind': None}


def test_a_failing_section_does_not_fail_the_rest(env, monkeypatch):
    add_alarm(f'{PREFIX}-api-5xx')

    class Broken:
        def get_queue_attributes(self, **kwargs):
            raise RuntimeError('arn:aws:sqs:secret')

    monkeypatch.setattr(env, 'sqs', Broken())
    body = call(env)
    assert body['dlq'] == {'error': 'unavailable'}
    assert body['alarms']['counts']['OK'] == 1
    assert 'error' not in body['compaction'] and 'error' not in body['pipelineErrors24h']
    assert 'secret' not in json.dumps(body)


def test_failed_response_is_not_cached(env, monkeypatch):
    class Broken:
        def get_queue_attributes(self, **kwargs):
            raise RuntimeError('boom')

    real = env.sqs
    monkeypatch.setattr(env, 'sqs', Broken())
    assert call(env)['dlq'] == {'error': 'unavailable'}

    monkeypatch.setattr(env, 'sqs', real)
    assert call(env)['dlq'] == {'messages': 0}


def test_second_call_is_served_from_cache(env):
    add_alarm(f'{PREFIX}-api-5xx')
    first = call(env)
    assert first['cached'] is False

    # Not visible until the cache expires
    add_alarm(f'{PREFIX}-detection-pipeline-errors', 'ALARM')
    second = call(env)
    assert second['cached'] is True
    assert second['alarms'] == first['alarms'] and second['generatedAt'] == first['generatedAt']


def test_expired_cache_is_recomputed(env):
    add_alarm(f'{PREFIX}-api-5xx')
    call(env)
    table = boto3.resource('dynamodb').Table('api-cache')
    item = table.get_item(Key={'cacheKey': 'system-health'})['Item']
    item['createdAt'] = int(time.time()) - 61
    table.put_item(Item=item)

    add_alarm(f'{PREFIX}-detection-pipeline-errors', 'ALARM')
    body = call(env)
    assert body['cached'] is False
    assert body['alarms']['counts']['ALARM'] == 1
