import json
from urllib.parse import urlparse, parse_qs

import boto3
import pytest
from moto import mock_aws

REPORT = {
    'version': 1, 'periodStart': '2026-03-04', 'periodEnd': '2026-03-10', 'generatedAt': '2026-03-10T07:00:00Z',
    'total': 7, 'bySeverity': {'CRITICAL': 0, 'HIGH': 2, 'MEDIUM': 1, 'LOW': 4},
    'topIps': [{'ip': '203.0.113.9', 'count': 3}], 'topTechniques': [{'id': 'T1485', 'name': 'Data Destruction', 'count': 2}],
    'narrative': {'overview': 'o', 'patterns': 'p', 'recommendation': 'r'}, 'model': 'test-model',
}


@pytest.fixture
def env(api_reports, monkeypatch):
    with mock_aws():
        s3 = boto3.client('s3')
        s3.create_bucket(Bucket='reports-bucket')
        table = boto3.resource('dynamodb').create_table(
            TableName='api-cache', BillingMode='PAY_PER_REQUEST',
            KeySchema=[{'AttributeName': 'cacheKey', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'cacheKey', 'AttributeType': 'S'}]
        )
        monkeypatch.setattr(api_reports, 'cache_table', table)
        # The handler's own client points at the regional endpoint; moto answers on the default one
        monkeypatch.setattr(api_reports, 's3', boto3.client('s3', config=api_reports.Config(signature_version='s3v4')))
        yield api_reports, s3, table


def put(s3, day, name, body):
    s3.put_object(Bucket='reports-bucket', Key=f'reports/{day}/{name}', Body=body)


def add_report(s3, day, pdf=True, **changes):
    report = dict(REPORT, periodEnd=day, **changes)
    put(s3, day, 'report.json', json.dumps(report))
    if pdf:
        put(s3, day, 'report.pdf', b'%PDF-1.5')


def call(module, route, path=None):
    res = module.lambda_handler({'routeKey': route, 'pathParameters': path or {}}, None)
    return res['statusCode'], json.loads(res['body'])


def test_list_is_newest_first_with_summary_and_pdf_flag(env):
    module, s3, _ = env
    add_report(s3, '2026-03-03', pdf=True, total=1)
    add_report(s3, '2026-03-10', pdf=False)

    code, body = call(module, 'GET /reports')
    assert code == 200
    assert [i['date'] for i in body['items']] == ['2026-03-10', '2026-03-03']
    newest = body['items'][0]
    assert newest['hasPdf'] is False
    assert newest['total'] == 7 and newest['bySeverity']['HIGH'] == 2
    assert newest['periodStart'] == '2026-03-04' and newest['periodEnd'] == '2026-03-10'
    assert body['items'][1]['hasPdf'] is True


def test_list_ignores_foreign_keys_and_dates_without_json(env):
    module, s3, _ = env
    put(s3, '2026-03-09', 'report.pdf', b'x')           # a PDF without its data is not listed
    put(s3, '2026-03-08', 'notes.txt', b'x')
    s3.put_object(Bucket='reports-bucket', Key='build-src/report-renderer-abc.zip', Body=b'x')
    add_report(s3, '2026-03-10')

    code, body = call(module, 'GET /reports')
    assert [i['date'] for i in body['items']] == ['2026-03-10']


def test_only_the_newest_twelve_are_read_and_the_list_is_capped(env):
    module, s3, _ = env
    for week in range(60):
        day = (module.date(2026, 3, 10) - module.timedelta(days=7 * week)).isoformat()
        put(s3, day, 'report.json', json.dumps(dict(REPORT, periodEnd=day)))

    code, body = call(module, 'GET /reports')
    assert len(body['items']) == 52
    assert all('total' in item for item in body['items'][:12])
    assert all('total' not in item for item in body['items'][12:])
    # The range of an older week is still known from its date
    assert body['items'][12]['periodEnd'] == body['items'][12]['date']


def test_list_is_cached_for_a_minute(env):
    module, s3, _ = env
    add_report(s3, '2026-03-10')
    assert call(module, 'GET /reports')[1]['cached'] is False

    add_report(s3, '2026-03-17')
    code, body = call(module, 'GET /reports')
    assert body['cached'] is True
    assert [i['date'] for i in body['items']] == ['2026-03-10']


def test_empty_list(env):
    module, _, _ = env
    code, body = call(module, 'GET /reports')
    assert code == 200 and body['items'] == []


def test_detail_returns_the_report_and_a_presigned_pdf_link(env):
    module, s3, _ = env
    add_report(s3, '2026-03-10')

    code, body = call(module, 'GET /reports/{date}', {'date': '2026-03-10'})
    assert code == 200
    assert body['total'] == 7 and body['narrative']['overview'] == 'o'
    assert body['hasPdf'] is True

    url = urlparse(body['pdfUrl'])
    query = parse_qs(url.query)
    assert url.path.endswith('/reports/2026-03-10/report.pdf')
    assert query['X-Amz-Expires'] == ['300']
    assert query['X-Amz-Algorithm'] == ['AWS4-HMAC-SHA256']
    assert query['response-content-disposition'] == ['attachment; filename="siem-lite-weekly-2026-03-10.pdf"']


def test_detail_without_pdf_has_no_link(env):
    module, s3, _ = env
    add_report(s3, '2026-03-10', pdf=False)

    code, body = call(module, 'GET /reports/{date}', {'date': '2026-03-10'})
    assert code == 200
    assert body['hasPdf'] is False
    assert 'pdfUrl' not in body


def test_missing_report_is_404(env):
    module, s3, _ = env
    add_report(s3, '2026-03-10')
    assert call(module, 'GET /reports/{date}', {'date': '2026-03-11'})[0] == 404


@pytest.mark.parametrize('value', ['', '2026-3-10', '20260310', '2026-13-01', '2026-02-30', '../etc/passwd', '2026-03-10/x', None, '2026-03-10\n'])
def test_bad_dates_are_400(env, value):
    module, _, _ = env
    code, body = call(module, 'GET /reports/{date}', {'date': value})
    assert code == 400
    assert 'date' in body['error']


def test_unknown_route_is_404(env):
    module, _, _ = env
    assert call(module, 'GET /nope')[0] == 404
