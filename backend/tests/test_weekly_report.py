import json
from datetime import datetime, timezone

import boto3
import pytest
from moto import mock_aws

# 2026-03-10 07:00:00 UTC, a Sunday: the window is 2026-03-04 to 2026-03-10
NOW = int(datetime(2026, 3, 10, 7, 0, 0, tzinfo=timezone.utc).timestamp())

INCIDENTS = [
    {'severity': 'HIGH', 'sourceipaddress': '203.0.113.9', 'mitretechniques': '[T1562.008, T1485]'},
    {'severity': 'HIGH', 'sourceipaddress': '203.0.113.9', 'mitretechniques': '[T1562.008]'},
    {'severity': 'LOW', 'sourceipaddress': '198.51.100.4', 'mitretechniques': '[T1110]'},
    {'severity': 'LOW', 'sourceipaddress': 'MULTIPLE', 'mitretechniques': '[]'},
]

NARRATIVE = {
    'overview': 'Four incidents this week, two of them High.',
    'patterns': 'Address 203.0.113.9 repeats; Disable or Modify Cloud Logs dominates.',
    'recommendation': 'Review CloudTrail permissions.',
}


class StubBedrock:
    def __init__(self, text=None, error=None):
        self.text = text
        self.error = error
        self.prompts = []

    def converse(self, **kwargs):
        self.prompts.append(kwargs['messages'][0]['content'][0]['text'])
        if self.error:
            raise self.error
        return {'output': {'message': {'content': [{'text': self.text}]}}}


@pytest.fixture
def env(weekly_summary, monkeypatch):
    with mock_aws():
        s3 = boto3.client('s3')
        s3.create_bucket(Bucket='reports-bucket')
        sns = boto3.client('sns')
        topic = sns.create_topic(Name='alerts-test')['TopicArn']
        monkeypatch.setattr(weekly_summary, 's3', s3)
        monkeypatch.setattr(weekly_summary, 'sns', sns)
        monkeypatch.setattr(weekly_summary, 'SNS_TOPIC_ARN', topic)
        monkeypatch.setattr(weekly_summary.time, 'time', lambda: NOW)
        published = []
        monkeypatch.setattr(sns, 'publish', lambda **kw: published.append(kw) or {'MessageId': 'm'})
        yield weekly_summary, s3, published


def run(module, monkeypatch, incidents, bedrock):
    monkeypatch.setattr(module, 'run_athena_query', lambda since: incidents)
    monkeypatch.setattr(module, 'bedrock_runtime', bedrock)
    module.lambda_handler({}, None)


def stored_report(s3):
    body = s3.get_object(Bucket='reports-bucket', Key='reports/2026-03-10/report.json')['Body'].read()
    return json.loads(body)


def test_report_json_has_the_agreed_shape(env, monkeypatch):
    module, s3, published = env
    run(module, monkeypatch, INCIDENTS, StubBedrock(text=json.dumps(NARRATIVE)))

    report = stored_report(s3)
    assert report['version'] == 1
    assert report['periodStart'] == '2026-03-04'
    assert report['periodEnd'] == '2026-03-10'
    assert report['generatedAt'] == '2026-03-10T07:00:00Z'
    assert report['total'] == 4
    assert report['bySeverity'] == {'CRITICAL': 0, 'HIGH': 2, 'MEDIUM': 0, 'LOW': 2}
    # MULTIPLE is not an address
    assert report['topIps'] == [{'ip': '203.0.113.9', 'count': 2}, {'ip': '198.51.100.4', 'count': 1}]
    assert report['topTechniques'][0] == {'id': 'T1562.008', 'name': 'Disable or Modify Cloud Logs', 'count': 2}
    assert report['narrative'] == NARRATIVE
    assert report['model'] == 'test-model'


def test_email_keeps_its_subject_and_points_to_the_pdf(env, monkeypatch):
    module, s3, published = env
    run(module, monkeypatch, INCIDENTS, StubBedrock(text=json.dumps(NARRATIVE)))

    assert published[0]['Subject'] == 'SIEM Lite - Weekly Security Report'
    message = published[0]['Message']
    assert 'Total incidents: 4' in message
    assert NARRATIVE['overview'] in message
    assert message.endswith('PDF report: available in the dashboard under Reports (2026-03-10).')


def test_json_inside_a_code_fence_is_parsed(env, monkeypatch):
    module, s3, _ = env
    fenced = '```json\n' + json.dumps(NARRATIVE) + '\n```'
    run(module, monkeypatch, INCIDENTS, StubBedrock(text=fenced))
    assert stored_report(s3)['narrative'] == NARRATIVE


def test_plain_paragraphs_are_split_when_the_model_ignores_the_format(env, monkeypatch):
    module, s3, _ = env
    text = 'First paragraph.\n\nSecond paragraph.\n\nThird paragraph.'
    run(module, monkeypatch, INCIDENTS, StubBedrock(text=text))
    assert stored_report(s3)['narrative'] == {
        'overview': 'First paragraph.', 'patterns': 'Second paragraph.', 'recommendation': 'Third paragraph.'
    }


def test_json_with_missing_keys_keeps_what_is_there(env, monkeypatch):
    module, s3, _ = env
    run(module, monkeypatch, INCIDENTS, StubBedrock(text='{"overview": "only this"}'))
    assert stored_report(s3)['narrative'] == {'overview': 'only this', 'patterns': '', 'recommendation': ''}


def test_markdown_is_removed_from_the_narrative(env, monkeypatch):
    module, s3, _ = env
    data = dict(NARRATIVE, overview='**Four** incidents # this week')
    run(module, monkeypatch, INCIDENTS, StubBedrock(text=json.dumps(data)))
    assert stored_report(s3)['narrative']['overview'] == 'Four incidents this week'


def test_bedrock_failure_still_writes_the_report_and_sends_the_email(env, monkeypatch):
    module, s3, published = env
    run(module, monkeypatch, INCIDENTS, StubBedrock(error=RuntimeError('throttled')))

    narrative = stored_report(s3)['narrative']
    assert narrative['overview'].startswith('Summary unavailable')
    assert narrative['patterns'] == '' and narrative['recommendation'] == ''
    assert len(published) == 1
    assert 'Summary unavailable' in published[0]['Message']


def test_zero_incident_week_writes_an_empty_report_without_calling_bedrock(env, monkeypatch):
    module, s3, published = env
    bedrock = StubBedrock(text='unused')
    run(module, monkeypatch, [], bedrock)

    assert bedrock.prompts == []
    report = stored_report(s3)
    assert report['total'] == 0
    assert report['bySeverity'] == {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
    assert report['topIps'] == [] and report['topTechniques'] == []
    assert report['narrative']['overview'].startswith('No incidents')
    assert report['model'] is None
    assert 'No incidents were recorded' in published[0]['Message']
    assert published[0]['Message'].endswith('(2026-03-10).')


def test_a_failed_write_does_not_stop_the_email(env, monkeypatch):
    module, s3, published = env

    def broken(**kwargs):
        raise RuntimeError('AccessDenied')

    monkeypatch.setattr(s3, 'put_object', broken)
    run(module, monkeypatch, INCIDENTS, StubBedrock(text=json.dumps(NARRATIVE)))
    assert len(published) == 1
    assert 'PDF report' not in published[0]['Message']
