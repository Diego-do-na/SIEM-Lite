from datetime import date

from shared.incident_query import incidents_source

D = date.fromisoformat


def source(start, end, watermark):
    return incidents_source('severity', D(start), D(end), D(watermark) if watermark else None,
                            'incidents', 'incidents_parquet')


def test_no_watermark_uses_json_only():
    assert source('2026-01-10', '2026-01-20', None) == (
        "(SELECT severity FROM incidents WHERE day BETWEEN '2026-01-10' AND '2026-01-20')"
    )


def test_range_fully_before_watermark_uses_parquet_only():
    assert source('2026-01-10', '2026-01-20', '2026-02-01') == (
        "(SELECT severity FROM incidents_parquet WHERE day BETWEEN '2026-01-10' AND '2026-01-20')"
    )


def test_range_ending_on_watermark_uses_parquet_only():
    assert source('2026-01-10', '2026-01-20', '2026-01-20') == (
        "(SELECT severity FROM incidents_parquet WHERE day BETWEEN '2026-01-10' AND '2026-01-20')"
    )


def test_range_fully_after_watermark_uses_json_only():
    assert source('2026-01-10', '2026-01-20', '2026-01-05') == (
        "(SELECT severity FROM incidents WHERE day BETWEEN '2026-01-10' AND '2026-01-20')"
    )


def test_range_starting_the_day_after_watermark_uses_json_only():
    assert source('2026-01-06', '2026-01-20', '2026-01-05') == (
        "(SELECT severity FROM incidents WHERE day BETWEEN '2026-01-06' AND '2026-01-20')"
    )


def test_straddling_range_splits_at_watermark_without_overlap():
    assert source('2026-01-10', '2026-01-20', '2026-01-15') == (
        "(SELECT severity FROM incidents_parquet WHERE day BETWEEN '2026-01-10' AND '2026-01-15'"
        " UNION ALL "
        "SELECT severity FROM incidents WHERE day BETWEEN '2026-01-16' AND '2026-01-20')"
    )


def test_watermark_at_month_end():
    assert "BETWEEN '2026-03-01' AND '2026-03-05'" in source('2026-02-20', '2026-03-05', '2026-02-28')


def test_single_day_range():
    assert source('2026-01-15', '2026-01-15', '2026-01-15').startswith('(SELECT severity FROM incidents_parquet')
    assert source('2026-01-16', '2026-01-16', '2026-01-15').startswith('(SELECT severity FROM incidents WHERE')


def test_empty_range_still_returns_a_valid_json_query():
    assert source('2026-01-20', '2026-01-10', None) == (
        "(SELECT severity FROM incidents WHERE day BETWEEN '2026-01-20' AND '2026-01-10')"
    )


def test_extra_where_goes_in_every_branch():
    sql = incidents_source('severity', D('2026-01-10'), D('2026-01-20'), D('2026-01-15'),
                           'incidents', 'incidents_parquet', extra_where='"timestamp" >= 5')
    assert sql.count('AND "timestamp" >= 5') == 2


def test_analytics_queries_keep_a_literal_day_in_every_branch(analytics):
    now = 1_768_867_200  # 2026-01-20 00:00 UTC
    for report in ('top-ips', 'mitre-techniques', 'severity-trend', 'score-distribution'):
        sql = analytics.build_query(report, now - 30 * 86400, now, D('2026-01-15'))
        assert sql.count('UNION ALL') == 1
        assert sql.count("day BETWEEN '") == 2
        assert 'incidents_parquet' in sql


def test_analytics_without_watermark_reads_json_only(analytics):
    sql = analytics.build_query('top-ips', 1_768_867_200 - 7 * 86400, 1_768_867_200, None)
    assert 'incidents_parquet' not in sql and 'UNION' not in sql
    assert "day BETWEEN '" in sql
