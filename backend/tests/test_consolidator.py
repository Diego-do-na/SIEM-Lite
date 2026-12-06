import time
from unittest.mock import MagicMock

import boto3
import pytest
from boto3.dynamodb.types import TypeSerializer

from conftest import load_handler, make_table

USER = 'arn:aws:iam::123456789012:user/attacker'
serializer = TypeSerializer()


@pytest.fixture
def consolidator(aws):
    make_table('incidents-test', 'severity', 'timestamp', range_type='N')
    module = load_handler('pipeline/incident_consolidator', 'consolidator_handler')
    module.bedrock_runtime = MagicMock()
    module.bedrock_runtime.converse.return_value = {'output': {'message': {'content': [{'text': 'insight'}]}}}
    return module


def expired_event(**attrs):
    now = int(time.time())
    base = {
        'userIdentity': USER, 'sourceIPAddress': 'ALL', 'globalCounts': 800, 'firstSeen': now - 100, 'lastSeen': now,
        'configChanges': {'StopLogging': {'count': 1, 'score': 400, 'awsRegion': 'us-east-1'},
                          'DisableKey': {'count': 1, 'score': 400, 'awsRegion': 'us-east-1'}},
    }
    base.update(attrs)
    image = {k: serializer.serialize(v) for k, v in base.items()}
    return {'Records': [{'eventName': 'REMOVE', 'dynamodb': {'OldImage': image}}]}


def stored():
    return boto3.resource('dynamodb').Table('incidents-test').scan()['Items']


def prompt_of(consolidator):
    return consolidator.bedrock_runtime.converse.call_args.kwargs['messages'][0]['content'][0]['text']


def test_aggregate_with_one_ip_is_skipped(consolidator):
    consolidator.lambda_handler(expired_event(sourceIPs={'203.0.113.10'}), None)
    assert stored() == []
    consolidator.bedrock_runtime.converse.assert_not_called()


def test_aggregate_with_two_ips_writes_correlated_incident(consolidator):
    consolidator.lambda_handler(expired_event(sourceIPs={'203.0.113.10', '198.51.100.20'}), None)
    [incident] = stored()
    assert incident['sourceIPAddress'] == 'MULTIPLE'
    assert incident['sourceIPs'] == ['198.51.100.20', '203.0.113.10']
    assert incident['correlation'] == 'ip-rotation'
    assert incident['severity'] == 'CRITICAL' and incident['globalScore'] == 800
    assert incident['defensiveActions'] == []
    assert '2 different source IPs' in prompt_of(consolidator)
    assert 'per-IP incidents carry the details' in prompt_of(consolidator)


def test_per_ip_item_is_consolidated_as_before(consolidator):
    event = expired_event(sourceIPAddress='203.0.113.10', globalCounts=400,
                          defensiveActions=[{'action': 'restart_logging', 'success': True}])
    consolidator.lambda_handler(event, None)
    [incident] = stored()
    assert incident['sourceIPAddress'] == '203.0.113.10'
    assert incident['severity'] == 'HIGH'
    assert 'correlation' not in incident and 'sourceIPs' not in incident
    assert len(incident['defensiveActions']) == 1
    assert 'Source IP: 203.0.113.10' in prompt_of(consolidator)


def test_aggregate_with_bonuses_and_two_ips_carries_them(consolidator):
    event = expired_event(
        sourceIPs={'203.0.113.10', '198.51.100.20'}, globalCounts=1000,
        bonuses={'sg-open-ingress': 200}, firedSequences={'sg-open-ingress'},
        configChanges={'StopLogging': {'count': 1, 'score': 400, 'awsRegion': 'us-east-1'},
                       'DisableKey': {'count': 1, 'score': 400, 'awsRegion': 'us-east-1'}})
    consolidator.lambda_handler(event, None)
    [incident] = stored()
    assert incident['correlation'] == 'ip-rotation'
    assert incident['firedSequences'] == ['sg-open-ingress']
    assert incident['bonuses'] == {'sg-open-ingress': 200}
    assert incident['actionScores']['sequence:sg-open-ingress'] == 200
    assert 'T1562.007' in incident['mitreTechniques']
    assert 'sg-open-ingress (A security group was created' in prompt_of(consolidator)


def test_aggregate_with_one_ip_and_bonuses_writes_a_sequence_incident(consolidator):
    event = expired_event(
        sourceIPs={'203.0.113.10'}, globalCounts=860, bonuses={'defense-evasion-chain': 200, 'diversity-3': 60},
        firedSequences={'defense-evasion-chain', 'diversity-3'})
    consolidator.lambda_handler(event, None)
    [incident] = stored()
    assert incident['sourceIPAddress'] == '203.0.113.10'
    assert incident['sourceIPs'] == ['203.0.113.10']
    assert incident['correlation'] == 'sequence'
    assert incident['severity'] == 'CRITICAL' and incident['globalScore'] == 860
    assert incident['firedSequences'] == ['defense-evasion-chain', 'diversity-3']
    assert incident['actionScores']['diversity:diversity-3'] == 60
    assert {'T1562.008', 'T1485'} <= set(incident['mitreTechniques'])
    assert incident['defensiveActions'] == []
    prompt = prompt_of(consolidator)
    assert 'Source IP: 203.0.113.10' in prompt and 'different source IPs' not in prompt
    assert 'defense-evasion-chain' in prompt


def test_per_ip_item_never_gets_sequence_fields(consolidator):
    consolidator.lambda_handler(expired_event(sourceIPAddress='203.0.113.10', globalCounts=400), None)
    [incident] = stored()
    assert 'firedSequences' not in incident and 'bonuses' not in incident
    assert 'Correlation rules' not in prompt_of(consolidator)
