import json

import pytest

from conftest import load_handler

PATH = {'severity': 'HIGH', 'timestamp': '1700000000'}


@pytest.fixture
def actions(incident_table):
    return load_handler('api/actions', 'api_actions_handler')


@pytest.fixture
def incidents(incident_table):
    return load_handler('api/incidents', 'api_incidents_handler')


def event(groups='[admin]', body=None, path=PATH, raw_body=None, claims=None):
    claim_set = {'sub': 'sub-123', 'username': 'user-abc', 'cognito:groups': groups}
    claim_set.update(claims or {})
    if groups is None:
        del claim_set['cognito:groups']
    return {
        'routeKey': 'POST /incidents/{severity}/{timestamp}/status',
        'pathParameters': path,
        'body': raw_body if raw_body is not None else json.dumps(body),
        'requestContext': {'authorizer': {'jwt': {'claims': claim_set}}},
    }


def call(module, ev):
    res = module.lambda_handler(ev, None)
    return res['statusCode'], json.loads(res['body'])


def stored(table, severity='HIGH', timestamp=1700000000):
    return table.get_item(Key={'severity': severity, 'timestamp': timestamp})['Item']


def test_admin_changes_status_and_history_is_appended(actions, incident_table):
    code, body = call(actions, event(body={'status': 'acknowledged', 'note': 'looking into it'}))
    assert code == 200
    assert body['status'] == 'acknowledged'
    assert body['statusUpdatedBy'] == 'user-abc'

    code, body = call(actions, event(body={'status': 'closed'}))
    assert code == 200

    item = stored(incident_table)
    assert item['status'] == 'closed'
    assert [h['status'] for h in item['statusHistory']] == ['acknowledged', 'closed']
    first = item['statusHistory'][0]
    assert first['by'] == 'user-abc' and first['note'] == 'looking into it' and int(first['at']) > 0
    assert item['statusUpdatedBy'] == 'user-abc'
    # The rest of the incident is untouched
    assert item['globalScore'] == 450 and item['sourceIPAddress'] == '203.0.113.9'


def test_email_is_preferred_as_author(actions, incident_table):
    call(actions, event(body={'status': 'closed'}, claims={'email': 'ana@example.com'}))
    assert stored(incident_table)['statusUpdatedBy'] == 'ana@example.com'


def test_viewer_gets_403_and_nothing_is_written(actions, incident_table):
    code, _ = call(actions, event(groups='[viewer]', body={'status': 'closed'}))
    assert code == 403
    assert 'status' not in stored(incident_table)


def test_no_groups_claim_gets_403(actions, incident_table):
    code, _ = call(actions, event(groups=None, body={'status': 'closed'}))
    assert code == 403


def test_group_name_must_match_exactly(actions, incident_table):
    code, _ = call(actions, event(groups='[superadmin administrators]', body={'status': 'closed'}))
    assert code == 403


@pytest.mark.parametrize('groups', ['[admin viewer]', ['viewer', 'admin'], 'admin', 'admin,viewer', '["admin","viewer"]'])
def test_groups_claim_as_string_or_list(actions, incident_table, groups):
    code, _ = call(actions, event(groups=groups, body={'status': 'acknowledged'}))
    assert code == 200


@pytest.mark.parametrize('body', [
    {'status': 'resolved'}, {'status': ''}, {'status': 1}, {'status': None}, {}, {'note': 'x'},
])
def test_bad_status_is_400(actions, incident_table, body):
    code, _ = call(actions, event(body=body))
    assert code == 400
    assert 'statusHistory' not in stored(incident_table)


def test_unknown_field_is_400(actions, incident_table):
    code, body = call(actions, event(body={'status': 'closed', 'severity': 'LOW'}))
    assert code == 400 and 'unknown field' in body['error']
    code, _ = call(actions, event(body={'status': 'closed', 'statusUpdatedBy': 'someone-else'}))
    assert code == 400
    assert 'status' not in stored(incident_table)


def test_note_limits(actions, incident_table):
    assert call(actions, event(body={'status': 'closed', 'note': 'x' * 500}))[0] == 200
    assert call(actions, event(body={'status': 'closed', 'note': 'x' * 501}))[0] == 400
    assert call(actions, event(body={'status': 'closed', 'note': 5}))[0] == 400


@pytest.mark.parametrize('raw', [None, '', 'not json', '[1]', '"closed"', '{"status": "closed", "note": "' + 'x' * 5000 + '"}'])
def test_bad_body_is_400(actions, incident_table, raw):
    ev = event()
    ev['body'] = raw
    assert call(actions, ev)[0] == 400


def test_missing_incident_is_404_and_creates_nothing(actions, incident_table):
    before = incident_table.scan()['Count']
    code, _ = call(actions, event(path={'severity': 'HIGH', 'timestamp': '1'}, body={'status': 'closed'}))
    assert code == 404
    assert incident_table.scan()['Count'] == before


def test_bad_path_params_are_400(actions, incident_table):
    assert call(actions, event(path={'severity': 'NOPE', 'timestamp': '1'}, body={'status': 'closed'}))[0] == 400
    assert call(actions, event(path={'severity': 'HIGH', 'timestamp': 'abc'}, body={'status': 'closed'}))[0] == 400


def test_authorization_is_checked_before_the_incident_exists(actions, incident_table):
    # A viewer must not learn whether an incident exists
    code, _ = call(actions, event(groups='[viewer]', path={'severity': 'HIGH', 'timestamp': '1'}, body={'status': 'closed'}))
    assert code == 403


def test_unknown_route_is_404(actions, incident_table):
    ev = event(body={'status': 'closed'})
    ev['routeKey'] = 'POST /other'
    assert call(actions, ev)[0] == 404


# ---- Read side ----

def test_detail_defaults_to_open_and_returns_history(actions, incidents, incident_table):
    detail = {'routeKey': 'GET /incidents/{severity}/{timestamp}', 'pathParameters': PATH}
    code, body = call(incidents, detail)
    assert code == 200 and body['status'] == 'open' and body['statusHistory'] == []

    call(actions, event(body={'status': 'acknowledged'}))
    code, body = call(incidents, detail)
    assert body['status'] == 'acknowledged' and len(body['statusHistory']) == 1


def list_call(incidents, **params):
    return call(incidents, {'routeKey': 'GET /incidents', 'queryStringParameters': params})


def test_list_has_status_and_filters_by_it(incidents, incident_table):
    code, body = list_call(incidents)
    assert code == 200
    assert {i['incidentId']: i['status'] for i in body['items']} == {'inc-1': 'open', 'inc-2': 'closed'}

    assert [i['incidentId'] for i in list_call(incidents, status='open')[1]['items']] == ['inc-1']
    assert [i['incidentId'] for i in list_call(incidents, status='closed')[1]['items']] == ['inc-2']
    assert list_call(incidents, status='acknowledged')[1]['items'] == []
    assert list_call(incidents, status='bogus')[0] == 400


def test_username_is_resolved_to_email_through_cognito(actions, incident_table):
    import boto3
    idp = boto3.client('cognito-idp')
    pool = idp.create_user_pool(PoolName='p')['UserPool']['Id']
    sub = idp.admin_create_user(UserPoolId=pool, Username='user-abc',
                                UserAttributes=[{'Name': 'email', 'Value': 'diego@example.com'}])
    actions.USER_POOL_ID = pool
    actions._emails.clear()
    code, body = call(actions, event(body={'status': 'closed'}))
    assert code == 200
    assert stored(incident_table)['statusUpdatedBy'] == 'diego@example.com'


def test_cognito_failure_keeps_the_username(actions, incident_table):
    actions.USER_POOL_ID = 'us-west-2_doesnotexist'
    actions._emails.clear()
    code, _ = call(actions, event(body={'status': 'closed'}))
    assert code == 200
    assert stored(incident_table)['statusUpdatedBy'] == 'user-abc'
