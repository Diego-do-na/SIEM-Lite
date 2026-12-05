import logging
from datetime import date, datetime, timedelta, timezone

logger = logging.getLogger()

# Item in the api_cache table with the last day the compaction job copied to Parquet.
# It has no `ttl` attribute on purpose, so DynamoDB never expires it
WATERMARK_KEY = 'compaction#watermark'


def to_day(epoch):
    return datetime.fromtimestamp(epoch, tz=timezone.utc).date()


def get_watermark(cache_table):
    # Last day fully compacted, or None. A failed read is not fatal: the JSON table always has every day,
    # so falling back to "no watermark" only costs speed, never correctness
    try:
        item = cache_table.get_item(Key={'cacheKey': WATERMARK_KEY}).get('Item')
        return date.fromisoformat(item['day']) if item else None
    except Exception:
        logger.warning('Could not read the compaction watermark, querying the JSON table only')
        return None


def _branch(columns, table, first, last, extra_where):
    # Literal dates (computed here, never from the request) so Athena prunes partitions
    where = f"day BETWEEN '{first.isoformat()}' AND '{last.isoformat()}'"
    if extra_where:
        where += f' AND {extra_where}'
    return f'SELECT {columns} FROM {table} WHERE {where}'


def incidents_source(columns, start_day, end_day, watermark, json_table, parquet_table, extra_where=''):
    # Subquery over [start_day, end_day]: days up to the watermark come from Parquet, newer days from JSON.
    # Both branches keep a literal `day` predicate; an empty branch is left out
    branches = []
    if watermark is not None:
        parquet_last = min(end_day, watermark)
        if start_day <= parquet_last:
            branches.append(_branch(columns, parquet_table, start_day, parquet_last, extra_where))
        json_first = max(start_day, watermark + timedelta(days=1))
    else:
        json_first = start_day

    if json_first <= end_day or not branches:
        # Also the fallback for an empty range, so the query is still valid (and returns nothing)
        branches.append(_branch(columns, json_table, json_first, end_day, extra_where))

    return '(' + ' UNION ALL '.join(branches) + ')'
