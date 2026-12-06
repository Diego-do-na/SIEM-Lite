import os
import json
import time
import base64
import logging

import boto3
from botocore.exceptions import ClientError

from shared import api_utils as api

logger = logging.getLogger()
logger.setLevel(logging.INFO)

table = boto3.resource('dynamodb').Table(os.environ['INCIDENT_TABLE_NAME'])

# Only these fields can come in the body, anything else is a 400 (no mass assignment)
ALLOWED_FIELDS = {'status', 'note'}
MAX_NOTE_LENGTH = 500
# The body is two short fields; this is far above that and far below what API Gateway accepts
MAX_BODY_BYTES = 4096


def read_body(event):
    raw = event.get('body')
    if raw is None or raw == '':
        raise ValueError('a JSON body is required')
    if event.get('isBase64Encoded'):
        try:
            raw = base64.b64decode(raw).decode('utf-8')
        except Exception:
            raise ValueError('the body is not valid')
    if len(raw.encode('utf-8')) > MAX_BODY_BYTES:
        raise ValueError('the body is too large')
    try:
        body = json.loads(raw)
    except ValueError:
        raise ValueError('the body is not valid JSON')
    if not isinstance(body, dict):
        raise ValueError('the body must be a JSON object')
    return body


def validate(body):
    unknown = set(body) - ALLOWED_FIELDS
    if unknown:
        raise ValueError(f"unknown field: {sorted(unknown)[0][:32]}")
    status = body.get('status')
    if not isinstance(status, str) or status not in api.STATUSES:
        raise ValueError(f"'status' must be one of {', '.join(api.STATUSES)}")
    note = body.get('note', '')
    if note is None:
        note = ''
    if not isinstance(note, str):
        raise ValueError("'note' must be text")
    note = note.strip()
    if len(note) > MAX_NOTE_LENGTH:
        raise ValueError(f"'note' must be at most {MAX_NOTE_LENGTH} characters")
    return status, note


def change_status(event):
    # The authorizer only proves the caller is signed in; the group is checked here, before anything else
    if 'admin' not in api.get_groups(event):
        return api.error(403, 'only admins can change the status of an incident')

    severity, timestamp = api.parse_incident_key(event.get('pathParameters') or {})
    status, note = validate(read_body(event))

    caller = api.caller_id(event)
    if not caller:
        # An audit trail without an author is worthless, so refuse instead of writing "unknown"
        return api.error(403, 'the caller could not be identified')

    now = int(time.time())
    entry = {'status': status, 'at': now, 'by': caller, 'note': note}
    try:
        # Only these four attributes are ever written. The condition keeps a typo in the URL from creating a
        # new, nearly empty item in the table
        result = table.update_item(
            Key={'severity': severity, 'timestamp': timestamp},
            UpdateExpression=(
                'SET #s = :status, statusUpdatedAt = :at, statusUpdatedBy = :by, '
                'statusHistory = list_append(if_not_exists(statusHistory, :empty), :entry)'
            ),
            ConditionExpression='attribute_exists(incidentId)',
            ExpressionAttributeNames={'#s': 'status'},
            ExpressionAttributeValues={
                ':status': status, ':at': now, ':by': caller, ':empty': [], ':entry': [entry]
            },
            ReturnValues='ALL_NEW'
        )
    except ClientError as e:
        if e.response['Error']['Code'] == 'ConditionalCheckFailedException':
            return api.error(404, 'incident not found')
        raise

    # The caller id is not logged, only that the change happened
    logger.info(f"Incident status changed: severity={severity}, status={status}")
    updated = result['Attributes']
    return api.response(200, {
        'status': updated['status'],
        'statusUpdatedAt': updated['statusUpdatedAt'],
        'statusUpdatedBy': updated['statusUpdatedBy'],
        'statusHistory': updated['statusHistory']
    })


def lambda_handler(event, context):
    route = event.get('routeKey', '')

    try:
        if route == 'POST /incidents/{severity}/{timestamp}/status':
            return change_status(event)
        return api.error(404, 'route not found')
    except ValueError as e:
        return api.error(400, str(e))
    except Exception:
        logger.exception(f"Error handling {route}")
        return api.server_error(context)
