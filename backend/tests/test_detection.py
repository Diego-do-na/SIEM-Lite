import json
from unittest.mock import MagicMock

import pytest

from conftest import load_handler
from shared import scoring

USER = 'arn:aws:iam::123456789012:user/attacker'
IP_A = '203.0.113.10'
IP_B = '198.51.100.20'


@pytest.fixture
def detection(tracker):
    module = load_handler('pipeline/detection', 'detection_handler')
    module.sns = MagicMock()
    module.lambda_client = MagicMock()
    return module


def config_event(event_name, ip, user=USER, **params):
    return {'source': 'aws.test', 'detail': {
        'eventName': event_name, 'eventSource': 'cloudtrail.amazonaws.com', 'eventTime': '2026-01-01T03:00:00Z',
        'awsRegion': 'us-east-1', 'sourceIPAddress': ip, 'userIdentity': {'arn': user},
        'requestParameters': params or None,
    }}


def denied_event(ip, name='ListBuckets', user=USER):
    event = config_event(name, ip, user)
    event['detail']['errorCode'] = 'AccessDenied'
    return event


def item(table, ip, user=USER):
    return table.get_item(Key={'userIdentity': user, 'sourceIPAddress': ip}).get('Item')


def test_ip_rotation_is_summed_on_the_aggregate(detection, tracker):
    detection.lambda_handler(config_event('StopLogging', IP_A, name='trail'), None)
    detection.lambda_handler(config_event('DisableKey', IP_B, keyId='key-1'), None)

    assert item(tracker, IP_A)['globalCounts'] == 400
    assert item(tracker, IP_B)['globalCounts'] == 400
    aggregate = item(tracker, scoring.AGGREGATE_SK)
    assert aggregate['globalCounts'] == 800
    assert aggregate['sourceIPs'] == {IP_A, IP_B}
    assert aggregate['ttl'] == aggregate['lastSeen'] + 15 * 60
    # the per-IP items do not carry the IP set or the alert marker
    assert 'sourceIPs' not in item(tracker, IP_A)
    assert 'alertedRank' not in item(tracker, IP_A)


def test_alert_message_has_ip_count_and_current_ip(detection, tracker):
    detection.lambda_handler(config_event('StopLogging', IP_A, name='trail'), None)
    detection.lambda_handler(config_event('DisableKey', IP_B, keyId='key-1'), None)

    messages = [c.kwargs['Message'] for c in detection.sns.publish.call_args_list]
    assert len(messages) == 2  # HIGH, then CRITICAL
    assert 'Source IPs seen in the window: 2' in messages[1]
    assert f'Current source IP: {IP_B}' in messages[1]
    assert IP_A not in messages[1]


def test_denied_calls_alert_once_per_severity_rank(detection, tracker):
    # 40 points each: HIGH at 400 (10th call), CRITICAL at 600 (15th call)
    for _ in range(30):
        detection.lambda_handler(denied_event(IP_A), None)

    subjects = [c.kwargs['Subject'] for c in detection.sns.publish.call_args_list]
    assert len(subjects) == 2
    assert 'HIGH' in subjects[0] and 'CRITICAL' in subjects[1]
    assert item(tracker, scoring.AGGREGATE_SK)['alertedRank'] == scoring.SEVERITY_RANK['CRITICAL']
    detection.lambda_handler(denied_event(IP_B), None)
    assert detection.sns.publish.call_count == 2


def test_soar_runs_for_every_critical_event_even_when_alert_is_deduped(detection, tracker):
    detection.lambda_handler(config_event('StopLogging', IP_A, name='trail-1'), None)  # HIGH, alert
    detection.lambda_handler(config_event('StopLogging', IP_A, name='trail-2'), None)  # CRITICAL, alert
    detection.lambda_handler(config_event('DisableKey', IP_B, keyId='key-1'), None)    # same rank: no alert
    detection.lambda_handler(config_event('DeleteTrail', IP_B, name='trail-3'), None)  # no alert

    assert detection.sns.publish.call_count == 2
    assert detection.lambda_client.invoke.call_count == 4
    calls = detection.lambda_client.invoke.call_args_list
    assert all(c.kwargs['InvocationType'] == 'Event' for c in calls)
    # the payload still names the per-IP identity
    assert json.loads(calls[2].kwargs['Payload']) == {
        'user_arn': USER, 'source_ip': IP_B, 'event_name': 'DisableKey', 'trail_name': None, 'key_id': 'key-1'}


def test_soar_not_called_below_high_or_for_non_critical_events(detection, tracker):
    detection.lambda_handler(config_event('DeleteSecurityGroup', IP_A), None)
    for _ in range(10):
        detection.lambda_handler(denied_event(IP_A), None)  # HIGH, but a denied call is not a critical event
    assert detection.lambda_client.invoke.call_count == 0


def test_rule3_off_keeps_per_ip_numbers(detection, tracker):
    detection.lambda_handler(denied_event(IP_A, 'ListBuckets'), None)
    detection.lambda_handler(denied_event(IP_A, 'ListBuckets'), None)
    detection.lambda_handler(config_event('StopLogging', IP_A, name='trail'), None)
    detection.lambda_handler(config_event('AuthorizeSecurityGroupIngress', IP_A), None)

    stored = item(tracker, IP_A)
    assert stored['globalCounts'] == 40 + 40 + 400
    assert stored['actionCounts']['ListBuckets']['count'] == 2
    assert stored['actionCounts']['ListBuckets']['score'] == 80
    assert len(stored['actionCounts']['ListBuckets']['timestamps']) == 2
    assert stored['actionCounts']['ListBuckets']['eventSource'] == 'cloudtrail.amazonaws.com'
    assert stored['configChanges']['StopLogging']['score'] == 400
    # security-group events are only recorded, they add no score
    sg = stored['configChanges']['AuthorizeSecurityGroupIngress']
    assert sg['count'] == 1 and 'score' not in sg
    assert {'firstSeen', 'lastSeen', 'ttl'} <= set(stored)


def test_same_multiplier_increment_on_both_items(detection, tracker, monkeypatch):
    monkeypatch.setattr(detection, 'get_behavior_multiplier', lambda *a: 1.5)
    detection.lambda_handler(config_event('StopLogging', IP_A, name='trail'), None)
    assert item(tracker, IP_A)['globalCounts'] == 600
    assert item(tracker, scoring.AGGREGATE_SK)['globalCounts'] == 600


def test_non_critical_config_event_adds_no_score_and_no_alert(detection, tracker):
    detection.lambda_handler(config_event('DeleteSecurityGroup', IP_A), None)
    aggregate = item(tracker, scoring.AGGREGATE_SK)
    assert 'globalCounts' not in aggregate
    assert aggregate['sourceIPs'] == {IP_A}
    assert detection.sns.publish.call_count == 0
