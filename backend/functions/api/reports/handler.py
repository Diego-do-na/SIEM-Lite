import os
import re
import json
import time
import logging
from datetime import date, timedelta

import boto3
from botocore.config import Config

from shared import api_utils as api

logger = logging.getLogger()
logger.setLevel(logging.INFO)

REGION = os.environ['AWS_REGION']
BUCKET = os.environ['REPORTS_BUCKET']
# SigV4 and the regional endpoint: without them the presigned URL of a bucket outside us-east-1 can be rejected
s3 = boto3.client('s3', region_name=REGION, endpoint_url=f'https://s3.{REGION}.amazonaws.com',
                  config=Config(signature_version='s3v4'))
cache_table = boto3.resource('dynamodb').Table(os.environ['CACHE_TABLE_NAME'])

DATE_PATTERN = re.compile(r'^\d{4}-\d{2}-\d{2}$')
KEY_PATTERN = re.compile(r'^reports/(\d{4}-\d{2}-\d{2})/report\.(json|pdf)$')
MAX_REPORTS = 52
# The summary of a report needs its JSON: only the newest ones are read, the rest show just the date
MAX_SUMMARIES = 12
PRESIGN_SECONDS = 300

CACHE_KEY = 'reports#list'
CACHE_MAX_AGE_SECONDS = 60
CACHE_TTL_SECONDS = 3600


def parse_date(value):
    # YYYY-MM-DD and a real calendar day. The value ends up in an S3 key, so nothing else is accepted
    if not DATE_PATTERN.fullmatch(value or ''):
        raise ValueError("'date' must be YYYY-MM-DD")
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise ValueError("'date' must be a valid date")


def list_report_files():
    # {date: {'json': bool, 'pdf': bool}}. A report is two objects, so a year of reports is about a hundred keys
    found = {}
    paginator = s3.get_paginator('list_objects_v2')
    for page in paginator.paginate(Bucket=BUCKET, Prefix='reports/'):
        for obj in page.get('Contents', []):
            match = KEY_PATTERN.match(obj['Key'])
            if match:
                found.setdefault(match.group(1), {'json': False, 'pdf': False})[match.group(2)] = True
    return found


def read_report(day):
    body = s3.get_object(Bucket=BUCKET, Key=f'reports/{day}/report.json')['Body'].read()
    try:
        return json.loads(body)
    except ValueError:
        # Not the caller's mistake (a ValueError would answer 400)
        raise RuntimeError('report.json is not valid JSON')


def summarize(day, files, with_summary):
    end = date.fromisoformat(day)
    item = {
        'date': day,
        'hasPdf': files['pdf'],
        'periodStart': (end - timedelta(days=6)).isoformat(),
        'periodEnd': day,
    }
    if with_summary:
        try:
            report = read_report(day)
            item.update({
                'periodStart': report.get('periodStart', item['periodStart']),
                'periodEnd': report.get('periodEnd', item['periodEnd']),
                'total': report.get('total'),
                'bySeverity': report.get('bySeverity'),
            })
        except Exception as e:
            # One unreadable report must not hide the others
            logger.warning(f"Could not read the summary of a report: {type(e).__name__}")
    return item


def list_reports():
    now = int(time.time())
    cached = cache_table.get_item(Key={'cacheKey': CACHE_KEY}).get('Item')
    # No data version here: reports are written once a week, so a short age limit is enough
    if cached and api.is_cache_valid(cached, 0, now, CACHE_MAX_AGE_SECONDS, CACHE_MAX_AGE_SECONDS):
        body = json.loads(cached['payload'])
        body['cached'] = True
        return api.response(200, body)

    files = list_report_files()
    days = sorted((d for d, f in files.items() if f['json']), reverse=True)[:MAX_REPORTS]
    items = [summarize(day, files[day], index < MAX_SUMMARIES) for index, day in enumerate(days)]
    body = {'generatedAt': now, 'cached': False, 'items': items}

    cache_table.put_item(Item={
        'cacheKey': CACHE_KEY,
        'version': 0,
        'createdAt': now,
        'payload': json.dumps({'generatedAt': now, 'items': items}),
        'ttl': now + CACHE_TTL_SECONDS
    })
    return api.response(200, body)


def get_report(path_params):
    day = parse_date(path_params.get('date'))
    day_text = day.isoformat()

    # Listing the folder (allowed by prefix) tells what exists; asking for a missing object directly would
    # return 403 instead of 404, because the role cannot list the whole bucket
    keys = {obj['Key'] for obj in s3.list_objects_v2(Bucket=BUCKET, Prefix=f'reports/{day_text}/').get('Contents', [])}
    if f'reports/{day_text}/report.json' not in keys:
        return api.error(404, 'report not found')

    report = read_report(day_text)
    has_pdf = f'reports/{day_text}/report.pdf' in keys
    report['date'] = day_text
    report['hasPdf'] = has_pdf
    if has_pdf:
        # Short-lived on purpose: the dashboard asks for a new one every time the button is pressed
        report['pdfUrl'] = s3.generate_presigned_url(
            'get_object',
            Params={
                'Bucket': BUCKET,
                'Key': f'reports/{day_text}/report.pdf',
                'ResponseContentDisposition': f'attachment; filename="siem-lite-weekly-{day_text}.pdf"',
                'ResponseContentType': 'application/pdf',
            },
            ExpiresIn=PRESIGN_SECONDS
        )
    return api.response(200, report)


def lambda_handler(event, context):
    route = event.get('routeKey', '')
    path_params = event.get('pathParameters') or {}

    try:
        if route == 'GET /reports':
            return list_reports()
        if route == 'GET /reports/{date}':
            return get_report(path_params)
        return api.error(404, 'route not found')
    except ValueError as e:
        return api.error(400, str(e))
    except Exception:
        logger.exception(f"Error handling {route}")
        return api.server_error(context)
