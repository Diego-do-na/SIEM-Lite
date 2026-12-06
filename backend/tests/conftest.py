import importlib.util
import os
import sys
from pathlib import Path

# Fake credentials and region before boto3 is imported anywhere: nothing here reaches a real account
os.environ.update({
    'AWS_DEFAULT_REGION': 'us-east-1',
    'AWS_REGION': 'us-east-1',
    'AWS_ACCESS_KEY_ID': 'testing',
    'AWS_SECRET_ACCESS_KEY': 'testing',
    'AWS_SESSION_TOKEN': 'testing',
    'THRESHOLD_TABLE_NAME': 'threshold-test',
    'INCIDENT_TABLE_NAME': 'incidents-test',
    'ALERT_TOPIC_ARN': 'arn:aws:sns:us-east-1:123456789012:alerts-test',
    'SOAR_RESPONSE_FUNCTION_NAME': 'soar-test',
    'BEDROCK_MODEL_ID': 'test-model',
    'ENABLE_BEHAVIOR_BASELINE': 'false',
})

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))  # makes `shared` importable, as in the Lambda zip

import boto3
import pytest
from moto import mock_aws

COMPACTION_ENV = {
    'ATHENA_DATABASE': 'siem_catalog',
    'ATHENA_TABLE': 'incidents',
    'ATHENA_PARQUET_TABLE': 'incidents_parquet',
    'ATHENA_WORKGROUP': 'siem-workgroup',
    'PROCESSED_BUCKET_NAME': 'processed-bucket',
    'WATERMARK_TABLE': 'api-cache',
    'WATERMARK_KEY': 'compaction#watermark',
}

ANALYTICS_ENV = {
    'INCIDENT_TABLE_NAME': 'incidents-table',
    'CACHE_TABLE_NAME': 'api-cache',
    'ATHENA_DATABASE': 'db',
    'ATHENA_TABLE': 'incidents',
    'ATHENA_PARQUET_TABLE': 'incidents_parquet',
    'ATHENA_WORKGROUP': 'wg',
}

SYSTEM_ENV = {
    'CACHE_TABLE_NAME': 'api-cache',
    'PREFIX': 'siem-lite-test',
    'DLQ_URL': 'https://sqs.us-east-1.amazonaws.com/123456789012/siem-lite-test-pipeline-dlq',
}


REPORTS_ENV = {
    'REPORTS_BUCKET': 'reports-bucket',
    'CACHE_TABLE_NAME': 'api-cache',
}

WEEKLY_ENV = {
    'CACHE_TABLE_NAME': 'api-cache',
    'ATHENA_DATABASE': 'db',
    'ATHENA_TABLE': 'incidents',
    'ATHENA_PARQUET_TABLE': 'incidents_parquet',
    'ATHENA_WORKGROUP': 'wg',
    'ATHENA_OUTPUT_LOCATION': 's3://athena-results/',
    'SNS_TOPIC_ARN': 'arn:aws:sns:us-east-1:123456789012:alerts-test',
    'BEDROCK_MODEL_ID': 'test-model',
    'REPORTS_BUCKET': 'reports-bucket',
}


def load_handler(relative_dir, name):
    # Every function is called handler.py, so each one is loaded under its own module name
    path = BACKEND / 'functions' / relative_dir / 'handler.py'
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def compaction(monkeypatch):
    for key, value in COMPACTION_ENV.items():
        monkeypatch.setenv(key, value)
    return load_handler('pipeline/compaction', 'compaction_handler')


@pytest.fixture
def analytics(monkeypatch):
    for key, value in ANALYTICS_ENV.items():
        monkeypatch.setenv(key, value)
    return load_handler('api/analytics', 'analytics_handler')


@pytest.fixture
def system(monkeypatch, aws):
    # Needs the mocked AWS first: the handler creates its clients when it is loaded
    for key, value in SYSTEM_ENV.items():
        monkeypatch.setenv(key, value)
    return load_handler('api/system', 'api_system_handler')


@pytest.fixture
def weekly_summary(monkeypatch):
    for key, value in WEEKLY_ENV.items():
        monkeypatch.setenv(key, value)
    return load_handler('pipeline/weekly_summary', 'weekly_summary_handler')


@pytest.fixture
def api_reports(monkeypatch):
    for key, value in REPORTS_ENV.items():
        monkeypatch.setenv(key, value)
    return load_handler('api/reports', 'api_reports_handler')


@pytest.fixture
def report_renderer():
    return load_handler('pipeline/report_renderer', 'report_renderer_handler')


@pytest.fixture
def aws():
    with mock_aws():
        yield


def make_table(name, hash_key, range_key, range_type='S'):
    return boto3.resource('dynamodb').create_table(
        TableName=name,
        BillingMode='PAY_PER_REQUEST',
        KeySchema=[{'AttributeName': hash_key, 'KeyType': 'HASH'}, {'AttributeName': range_key, 'KeyType': 'RANGE'}],
        AttributeDefinitions=[
            {'AttributeName': hash_key, 'AttributeType': 'S'},
            {'AttributeName': range_key, 'AttributeType': range_type},
        ],
    )


@pytest.fixture
def tracker(aws):
    return make_table(os.environ['THRESHOLD_TABLE_NAME'], 'userIdentity', 'sourceIPAddress')


@pytest.fixture
def incident_table():
    with mock_aws():
        dynamodb = boto3.resource('dynamodb')
        table = dynamodb.create_table(
            TableName=os.environ['INCIDENT_TABLE_NAME'],
            KeySchema=[{'AttributeName': 'severity', 'KeyType': 'HASH'}, {'AttributeName': 'timestamp', 'KeyType': 'RANGE'}],
            AttributeDefinitions=[{'AttributeName': 'severity', 'AttributeType': 'S'}, {'AttributeName': 'timestamp', 'AttributeType': 'N'}],
            BillingMode='PAY_PER_REQUEST',
        )
        table.put_item(Item={
            'severity': 'HIGH', 'timestamp': 1700000000, 'incidentId': 'inc-1', 'globalScore': 450,
            'sourceIPAddress': '203.0.113.9', 'userIdentity': 'arn:aws:iam::123456789012:user/alice',
        })
        table.put_item(Item={
            'severity': 'LOW', 'timestamp': 1700000100, 'incidentId': 'inc-2', 'globalScore': 40,
            'sourceIPAddress': '203.0.113.10', 'userIdentity': 'arn:aws:iam::123456789012:user/bob',
            'status': 'closed',
        })
        yield table
