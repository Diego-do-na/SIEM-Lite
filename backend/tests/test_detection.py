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


# ---- sequence rules and diversity bonus ----

@pytest.fixture
def clock(detection):
    # The handler reads the time from here, so the order of events inside a window is controlled
    state = {'now': 1_000_000}
    real = detection.time
    detection.time = type('Clock', (), {
        'time': staticmethod(lambda: state['now']), 'strftime': staticmethod(real.strftime), 'gmtime': staticmethod(real.gmtime)})
    return state


def at(clock, detection, seconds, event):
    clock['now'] = 1_000_000 + seconds
    detection.lambda_handler(event, None)


def aggregate_of(tracker):
    return item(tracker, scoring.AGGREGATE_SK)


def fired(tracker):
    return aggregate_of(tracker).get('firedSequences') or set()


def test_sg_open_ingress_fires_once_with_bonus(detection, tracker, clock):
    at(clock, detection, 0, config_event('CreateSecurityGroup', IP_A))
    at(clock, detection, 5, config_event('AuthorizeSecurityGroupIngress', IP_B))  # any IP counts
    at(clock, detection, 9, config_event('AuthorizeSecurityGroupIngress', IP_B))
    aggregate = aggregate_of(tracker)
    assert aggregate['firedSequences'] == {'sg-open-ingress'}
    assert aggregate['bonuses'] == {'sg-open-ingress': 200}
    assert aggregate['globalCounts'] == 200  # security-group events add no score of their own
    assert detection.sns.publish.call_count == 0  # 200 is MEDIUM: no email, and no SOAR


def test_sequence_order_matters(detection, tracker, clock):
    at(clock, detection, 0, config_event('AuthorizeSecurityGroupIngress', IP_A))
    at(clock, detection, 5, config_event('CreateSecurityGroup', IP_A))
    aggregate = aggregate_of(tracker)
    assert 'firedSequences' not in aggregate and 'globalCounts' not in aggregate


def test_defense_evasion_chain_needs_two_distinct_trail_actions_and_a_key_action(detection, tracker, clock):
    at(clock, detection, 0, config_event('UpdateTrail', IP_A, name='t'))
    at(clock, detection, 1, config_event('UpdateTrail', IP_A, name='t'))  # same action twice is not distinct
    at(clock, detection, 2, config_event('ScheduleKeyDeletion', IP_A, keyId='k'))
    assert not fired(tracker)
    at(clock, detection, 3, config_event('StopLogging', IP_A, name='t'))
    aggregate = aggregate_of(tracker)
    assert aggregate['firedSequences'] == {'defense-evasion-chain', 'diversity-3'}
    assert aggregate['bonuses']['defense-evasion-chain'] == 200
    assert aggregate['globalCounts'] == 400 + 400 + 200 + 60


def test_recon_then_change_needs_the_change_after_the_fifth_denied_call(detection, tracker, clock):
    for i in range(4):
        at(clock, detection, i, denied_event(IP_A))
    at(clock, detection, 10, config_event('DeleteSecurityGroup', IP_A))
    at(clock, detection, 11, denied_event(IP_B, 'GetObject'))  # fifth denied call, after the change
    assert 'recon-then-change' not in fired(tracker)
    at(clock, detection, 20, config_event('RevokeSecurityGroupIngress', IP_B))
    aggregate = aggregate_of(tracker)
    assert aggregate['bonuses']['recon-then-change'] == 150
    assert aggregate['globalCounts'] == 5 * 40 + 60 + 150  # diversity-3 also holds (3 distinct actions)


def test_diversity_tiers_fire_once_each(detection, tracker, clock):
    at(clock, detection, 0, denied_event(IP_A, 'ListBuckets'))
    at(clock, detection, 1, denied_event(IP_A, 'ListUsers'))
    assert not fired(tracker)
    at(clock, detection, 2, denied_event(IP_B, 'GetObject'))
    assert aggregate_of(tracker)['bonuses'] == {'diversity-3': 60}
    at(clock, detection, 3, denied_event(IP_B, 'ListRoles'))
    assert aggregate_of(tracker)['bonuses'] == {'diversity-3': 60}
    at(clock, detection, 4, denied_event(IP_B, 'GetUser'))
    aggregate = aggregate_of(tracker)
    assert aggregate['bonuses'] == {'diversity-3': 60, 'diversity-5': 100}
    assert aggregate['globalCounts'] == 5 * 40 + 160
    at(clock, detection, 5, denied_event(IP_B, 'GetUser'))
    assert aggregate_of(tracker)['globalCounts'] == 6 * 40 + 160  # tiers are not added again


def test_second_evaluation_does_not_add_again(detection, tracker, clock):
    at(clock, detection, 0, config_event('CreateSecurityGroup', IP_A))
    at(clock, detection, 1, config_event('AuthorizeSecurityGroupIngress', IP_A))
    key = {'userIdentity': USER, 'sourceIPAddress': scoring.AGGREGATE_SK}
    # a concurrent event that still sees the aggregate from before the first bonus
    stale = {'configChanges': {
        'CreateSecurityGroup': {'timestamps': [1]}, 'AuthorizeSecurityGroupIngress': {'timestamps': [2]}}}
    assert [rule for rule, _ in detection.correlation.evaluate(stale)] == ['sg-open-ingress']
    assert detection.apply_bonuses(tracker, key, stale) is stale  # the condition refuses, nothing is added
    assert detection.add_bonus(tracker, key, 'sg-open-ingress', 200) is None
    assert aggregate_of(tracker)['globalCounts'] == 200


def test_no_bonus_on_per_ip_items(detection, tracker, clock):
    at(clock, detection, 0, config_event('CreateSecurityGroup', IP_A))
    at(clock, detection, 1, config_event('AuthorizeSecurityGroupIngress', IP_A))
    at(clock, detection, 2, denied_event(IP_A, 'ListBuckets'))
    per_ip = item(tracker, IP_A)
    assert per_ip['globalCounts'] == 40
    assert 'bonuses' not in per_ip and 'firedSequences' not in per_ip


def test_bonus_can_alert_but_never_calls_soar(detection, tracker, clock):
    for i in range(5):
        at(clock, detection, i, denied_event(IP_A))  # 200
    at(clock, detection, 10, config_event('CreateSecurityGroup', IP_A))
    at(clock, detection, 11, config_event('AuthorizeSecurityGroupIngress', IP_A))  # +200 sequence, +60 diversity
    at(clock, detection, 12, config_event('DeleteSecurityGroup', IP_A))
    assert aggregate_of(tracker)['globalCounts'] == 610
    # recon-then-change (+150) fired on the first change; the score reached CRITICAL by bonuses alone, one email
    assert detection.sns.publish.call_count == 1
    assert 'Correlation rules fired: ' in detection.sns.publish.call_args.kwargs['Message']
    assert detection.lambda_client.invoke.call_count == 0
