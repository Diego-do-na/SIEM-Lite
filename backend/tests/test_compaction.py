from datetime import date

import boto3
import pytest
from moto import mock_aws

D = date.fromisoformat
TODAY = D('2026-03-10')


class FakeContext:
    def __init__(self, remaining_seconds=300):
        self.remaining = remaining_seconds

    def get_remaining_time_in_millis(self):
        return int(self.remaining * 1000)


class ShrinkingContext(FakeContext):
    # Every check of the clock "costs" 150 seconds, like a slow day of compaction
    def get_remaining_time_in_millis(self):
        value = super().get_remaining_time_in_millis()
        self.remaining -= 150
        return value


class StubAthena:
    # Records every query; `states` is the sequence of polled states (the last one repeats)
    def __init__(self, states=('SUCCEEDED',), on_start=None):
        self.queries = []
        self.stopped = []
        self.states = list(states)
        self.on_start = on_start

    def start_query_execution(self, **kwargs):
        self.queries.append(kwargs['QueryString'])
        if self.on_start:
            self.on_start(kwargs['QueryString'])
        return {'QueryExecutionId': f'q{len(self.queries)}'}

    def get_query_execution(self, QueryExecutionId):
        state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        return {'QueryExecution': {'Status': {'State': state, 'StateChangeReason': 'boom'}}}

    def stop_query_execution(self, QueryExecutionId):
        self.stopped.append(QueryExecutionId)


@pytest.fixture
def aws(compaction, monkeypatch):
    with mock_aws():
        table = boto3.resource('dynamodb').create_table(
            TableName='api-cache', BillingMode='PAY_PER_REQUEST',
            KeySchema=[{'AttributeName': 'cacheKey', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'cacheKey', 'AttributeType': 'S'}]
        )
        s3 = boto3.client('s3')
        s3.create_bucket(Bucket='processed-bucket')
        monkeypatch.setattr(compaction, 'cache_table', table)
        monkeypatch.setattr(compaction, 's3', s3)
        monkeypatch.setattr(compaction, 'athena', StubAthena())
        monkeypatch.setattr(compaction, 'today_utc', lambda: TODAY)
        monkeypatch.setattr(compaction, 'POLL_INTERVAL_SECONDS', 0)
        yield table, s3


def set_watermark(table, day):
    table.put_item(Item={'cacheKey': 'compaction#watermark', 'day': day})


def watermark(table):
    item = table.get_item(Key={'cacheKey': 'compaction#watermark'}).get('Item')
    return item and item['day']


def inserted_days(compaction):
    return [q.split("day = '")[1].rstrip("'") for q in compaction.athena.queries]


def test_continues_from_the_day_after_the_watermark_up_to_yesterday(compaction, aws):
    table, _ = aws
    set_watermark(table, '2026-03-05')
    result = compaction.lambda_handler({}, FakeContext())
    assert inserted_days(compaction) == ['2026-03-06', '2026-03-07', '2026-03-08', '2026-03-09']
    assert watermark(table) == '2026-03-09'
    assert result['compacted'] == 4 and result['stoppedEarly'] is False


def test_first_run_without_watermark_starts_90_days_back(compaction, aws):
    table, _ = aws
    compaction.lambda_handler({}, FakeContext())
    days = inserted_days(compaction)
    assert days[0] == '2025-12-10' and days[-1] == '2026-03-09' and len(days) == 90
    assert watermark(table) == '2026-03-09'


def test_nothing_to_do_when_watermark_is_yesterday(compaction, aws):
    table, _ = aws
    set_watermark(table, '2026-03-09')
    result = compaction.lambda_handler({}, FakeContext())
    assert compaction.athena.queries == [] and result['compacted'] == 0


def test_insert_uses_explicit_columns_and_a_literal_day(compaction):
    sql = compaction.build_insert(D('2026-03-09'))
    assert sql.startswith('INSERT INTO incidents_parquet SELECT incidentid, severity,')
    assert '"timestamp"' in sql
    assert ", day FROM incidents WHERE day = '2026-03-09'" in sql
    assert '*' not in sql


def test_existing_parquet_objects_of_the_day_are_deleted_before_the_insert(compaction, aws):
    table, s3 = aws
    set_watermark(table, '2026-03-07')
    s3.put_object(Bucket='processed-bucket', Key='parquet/day=2026-03-08/old.parquet', Body=b'x')
    s3.put_object(Bucket='processed-bucket', Key='parquet/day=2026-03-09/keep.parquet', Body=b'x')
    seen = []

    def on_start(query):
        seen.append([o['Key'] for o in s3.list_objects_v2(Bucket='processed-bucket').get('Contents', [])])

    compaction.athena.on_start = on_start
    compaction.lambda_handler({'from': '2026-03-08', 'to': '2026-03-08'}, FakeContext())
    assert seen == [['parquet/day=2026-03-09/keep.parquet']]


def test_a_failed_day_keeps_the_watermark_on_the_last_good_day(compaction, aws, monkeypatch):
    table, _ = aws
    set_watermark(table, '2026-03-05')
    calls = []

    def flaky(query, max_wait):
        calls.append(query)
        if len(calls) == 2:
            raise RuntimeError('Athena query FAILED: boom')

    monkeypatch.setattr(compaction, 'run_insert', flaky)
    with pytest.raises(RuntimeError):
        compaction.lambda_handler({}, FakeContext())
    assert watermark(table) == '2026-03-06'


def test_failed_athena_state_raises_and_keeps_the_watermark(compaction, aws):
    table, _ = aws
    set_watermark(table, '2026-03-08')
    compaction.athena.states = ['RUNNING', 'FAILED']
    with pytest.raises(RuntimeError):
        compaction.lambda_handler({}, FakeContext())
    assert watermark(table) == '2026-03-08'


def test_timeout_stops_the_query_and_keeps_the_watermark(compaction, aws, monkeypatch):
    table, _ = aws
    set_watermark(table, '2026-03-08')
    compaction.athena.states = ['RUNNING']
    # 61s left minus this margin leaves a zero-length wait window
    monkeypatch.setattr(compaction, 'POLL_MARGIN_SECONDS', 61)
    with pytest.raises(TimeoutError):
        compaction.lambda_handler({}, FakeContext(remaining_seconds=61))
    assert compaction.athena.stopped == ['q1']
    assert watermark(table) == '2026-03-08'


def test_stops_early_without_failing_when_time_is_low(compaction, aws):
    table, _ = aws
    set_watermark(table, '2026-03-05')
    result = compaction.lambda_handler({}, ShrinkingContext(300))
    assert inserted_days(compaction) == ['2026-03-06', '2026-03-07']
    assert result['stoppedEarly'] is True and result['nextFrom'] == '2026-03-08'
    assert watermark(table) == '2026-03-07'


def test_days_without_data_still_advance(compaction, aws):
    table, _ = aws
    set_watermark(table, '2026-03-07')
    compaction.lambda_handler({}, FakeContext())
    assert watermark(table) == '2026-03-09'  # the stub writes nothing, like an empty day


def test_backfill_before_the_watermark_never_moves_it_backwards(compaction, aws):
    table, _ = aws
    set_watermark(table, '2026-03-05')
    compaction.lambda_handler({'from': '2026-02-01', 'to': '2026-02-03'}, FakeContext())
    assert inserted_days(compaction) == ['2026-02-01', '2026-02-02', '2026-02-03']
    assert watermark(table) == '2026-03-05'


def test_backfill_range_is_capped_at_yesterday(compaction, aws):
    table, _ = aws
    set_watermark(table, '2026-03-05')
    compaction.lambda_handler({'from': '2026-03-08', 'to': '2026-03-30'}, FakeContext())
    assert inserted_days(compaction) == ['2026-03-08', '2026-03-09']


def test_backfill_with_a_gap_does_not_claim_the_days_in_between(compaction, aws):
    table, _ = aws
    set_watermark(table, '2026-03-01')
    compaction.lambda_handler({'from': '2026-03-05', 'to': '2026-03-06'}, FakeContext())
    assert watermark(table) == '2026-03-01'


def test_backfill_contiguous_with_the_watermark_advances_it(compaction, aws):
    table, _ = aws
    set_watermark(table, '2026-03-01')
    compaction.lambda_handler({'from': '2026-03-02', 'to': '2026-03-04'}, FakeContext())
    assert watermark(table) == '2026-03-04'


def test_invalid_dates_are_rejected(compaction, aws):
    with pytest.raises(ValueError):
        compaction.lambda_handler({'from': 'yesterday'}, FakeContext())


def test_watermark_item_has_no_ttl_and_cannot_go_backwards(compaction, aws):
    table, _ = aws
    compaction.write_watermark(D('2026-03-05'))
    compaction.write_watermark(D('2026-03-01'))
    item = table.get_item(Key={'cacheKey': 'compaction#watermark'})['Item']
    assert item['day'] == '2026-03-05' and 'ttl' not in item


def test_range_planning(compaction):
    assert compaction.plan_range({}, D('2026-03-05'), TODAY) == (D('2026-03-06'), D('2026-03-09'))
    assert compaction.plan_range({'from': '2026-03-01'}, None, TODAY) == (D('2026-03-01'), D('2026-03-09'))
    assert compaction.plan_range({'to': '2026-03-07'}, D('2026-03-05'), TODAY) == (D('2026-03-06'), D('2026-03-07'))
