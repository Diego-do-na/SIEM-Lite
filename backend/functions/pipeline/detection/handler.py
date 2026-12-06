import json
import os
import logging
import time

import boto3
from botocore.exceptions import ClientError
from boto3.dynamodb.conditions import Key

from shared import scoring, behavior_baseline, correlation, metrics

# Initialize the DynamoDB resource and the SNS client. The DynamoDB table name and the SNS topic ARN are retrieved from environment variables.
dynamodb = boto3.resource('dynamodb')

# Initialize the SNS client and get the alert topic ARN from environment variables
alert_topic_arn = os.environ.get('ALERT_TOPIC_ARN')
sns = boto3.client('sns')

# Initialize the Lambda client for the SOAR response functionality.
lambda_client = boto3.client('lambda')

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Rule 3: behavior multiplier (time of day + source IP). Optional module.
# Everything is set via env vars; if ENABLE_BEHAVIOR_BASELINE != 'true' the multiplier is always 1.0.

BASELINE_ENABLED = os.environ.get('ENABLE_BEHAVIOR_BASELINE', 'false').lower() == 'true'
BASELINE_TABLE_NAME = os.environ.get('BASELINE_TABLE_NAME')
N0_DAYS = float(os.environ.get('BASELINE_N0_DAYS', '14'))          # days until full confidence
TIME_AMPLITUDE = float(os.environ.get('BASELINE_TIME_AMPLITUDE', '0.5'))   # time multiplier: 1 +/- 0.5
M_MAX = float(os.environ.get('BASELINE_M_MAX', '2.0'))             # global cap on the product

baseline_table = dynamodb.Table(BASELINE_TABLE_NAME) if BASELINE_TABLE_NAME else None


def load_baseline(principal):
    items = []
    kwargs = {'KeyConditionExpression': Key('userIdentity').eq(principal)}
    while True:
        resp = baseline_table.query(**kwargs)
        items.extend(resp.get('Items', []))
        last_key = resp.get('LastEvaluatedKey')
        if not last_key:
            break
        kwargs['ExclusiveStartKey'] = last_key
    return items


def get_behavior_multiplier(user_identity, event_time, source_ip, is_critical):
    # Returns 1.0 when disabled, no baseline, or on any error
    if not BASELINE_ENABLED or baseline_table is None:
        return 1.0

    principal = behavior_baseline.get_principal_key(user_identity)
    if not principal:
        return 1.0

    try:
        items = load_baseline(principal)
        hour_record = next((i for i in items if i.get('recordType') == 'HOUR'), None)
        if not hour_record:
            return 1.0

        confidence = min(1.0, float(hour_record.get('daysSeen', 0)) / N0_DAYS)
        if confidence <= 0:
            return 1.0

        s = behavior_baseline.time_signal(hour_record, event_time)
        if is_critical:
            s = max(s, 0.0)  # critical actions never go below 1.0
        m_time = 1 + confidence * TIME_AMPLITUDE * s
        m_ip = 1 + confidence * behavior_baseline.ip_bump(items, source_ip)

        return min(m_time * m_ip, M_MAX)

    except Exception as e:
        logger.error(f"Baseline lookup failed: {type(e).__name__}")
        metrics.emit_error("detection")
        return 1.0


WINDOW_SECONDS = 15 * 60


def record_event(table, key, branch_attr, event_name, increment, event_source, aws_region, now, source_ip_set=None, return_values='UPDATED_NEW'):
    # Writes one event on one tracker item and returns the attributes (UPDATED_NEW, or ALL_NEW for the aggregate).
    # branch_attr: 'actionCounts' (denied calls) or 'configChanges' (Rule 1).
    # increment: score to add, or None for an event that is only recorded (non-critical config events).
    # source_ip_set: only for the aggregate item, adds the real source IP to its set of IPs.
    # A nested map cannot be created and filled in one expression, hence the two prior steps.
    table.update_item(
        Key=key,
        UpdateExpression='SET #b = if_not_exists(#b, :empty_map)',
        ExpressionAttributeNames={'#b': branch_attr},
        ExpressionAttributeValues={':empty_map': {}}
    )

    table.update_item(
        Key=key,
        UpdateExpression='SET #b.#eN = if_not_exists(#b.#eN, :empty_map)',
        ExpressionAttributeNames={'#b': branch_attr, '#eN': event_name},
        ExpressionAttributeValues={':empty_map': {}}
    )

    names = {
        '#b': branch_attr,
        '#eN': event_name,
        '#c': 'count',
        '#ts': 'timestamps',
        '#es': 'eventSource',
        '#ar': 'awsRegion',
        '#t': 'ttl',
        '#fS': 'firstSeen',
        '#lS': 'lastSeen'
    }
    values = {
        ':zero': 0,
        ':one': 1,
        ':empty_list': [],
        ':new_timestamp': [now],
        ':event_source': event_source,
        ':aws_region': aws_region,
        ':ttl_value': now + WINDOW_SECONDS,
        ':event_time': now
    }

    score_clauses = ''
    if increment is not None:
        names['#gC'] = 'globalCounts'
        names['#sc'] = 'score'
        values[':increment'] = increment
        score_clauses = (
            '#gC = if_not_exists(#gC, :zero) + :increment, '
            '#b.#eN.#sc = if_not_exists(#b.#eN.#sc, :zero) + :increment, '
        )

    expression = (
        'SET '
        + score_clauses +
        '#t = :ttl_value, '
        '#b.#eN.#c = if_not_exists(#b.#eN.#c, :zero) + :one, '
        '#b.#eN.#ts = list_append(if_not_exists(#b.#eN.#ts, :empty_list), :new_timestamp), '
        '#b.#eN.#es = :event_source, '
        '#b.#eN.#ar = :aws_region, '
        '#fS = if_not_exists(#fS, :event_time), '
        '#lS = :event_time'
    )

    if source_ip_set is not None:
        names['#sIPs'] = 'sourceIPs'
        values[':ip_set'] = source_ip_set
        expression += ' ADD #sIPs :ip_set'

    response = table.update_item(
        Key=key,
        UpdateExpression=expression,
        ExpressionAttributeNames=names,
        ExpressionAttributeValues=values,
        ReturnValues=return_values
    )
    return response.get('Attributes', {})


def add_bonus(table, key, rule_id, bonus):
    # Adds one bonus to the aggregate score, once per window: the condition fails if another event
    # already recorded this rule. Returns the new attributes, or None when it was already recorded.
    # The map must exist before a key is set inside it, hence the separate first step.
    table.update_item(
        Key=key,
        UpdateExpression='SET #bs = if_not_exists(#bs, :empty_map)',
        ExpressionAttributeNames={'#bs': 'bonuses'},
        ExpressionAttributeValues={':empty_map': {}}
    )
    try:
        response = table.update_item(
            Key=key,
            UpdateExpression='SET #gC = if_not_exists(#gC, :zero) + :bonus, #bs.#id = :bonus ADD #fs :rule_set',
            ConditionExpression='attribute_not_exists(#fs) OR NOT contains(#fs, :rule)',
            ExpressionAttributeNames={'#gC': 'globalCounts', '#bs': 'bonuses', '#id': rule_id, '#fs': 'firedSequences'},
            ExpressionAttributeValues={':zero': 0, ':bonus': bonus, ':rule': rule_id, ':rule_set': {rule_id}},
            ReturnValues='ALL_NEW'
        )
        return response['Attributes']
    except ClientError as e:
        if e.response['Error']['Code'] == 'ConditionalCheckFailedException':
            return None
        raise


def apply_bonuses(table, aggregate_key, aggregate_attrs):
    # Sequence rules and diversity tiers, on the aggregate item only. Returns the latest attributes,
    # so the severity uses the score with every bonus (and every concurrent event) included.
    for rule_id, bonus in correlation.evaluate(aggregate_attrs):
        updated = add_bonus(table, aggregate_key, rule_id, bonus)
        if updated is not None:
            aggregate_attrs = updated
            logger.info(f"Correlation bonus applied: {rule_id}")
    return aggregate_attrs


def claim_alert(table, key, severity):
    # Marks the aggregate item as alerted at this rank. Returns False when it already alerted
    # at this rank or higher, so one window sends at most one email per severity level.
    try:
        table.update_item(
            Key=key,
            UpdateExpression='SET #aR = :rank',
            ConditionExpression='attribute_not_exists(#aR) OR #aR < :rank',
            ExpressionAttributeNames={'#aR': 'alertedRank'},
            ExpressionAttributeValues={':rank': scoring.SEVERITY_RANK[severity]}
        )
        return True
    except ClientError as e:
        if e.response['Error']['Code'] == 'ConditionalCheckFailedException':
            return False
        raise


def process_severity(table, aggregate_key, aggregate_attrs, user_arn, source_ip, event_name, trail_name, key_id):
    # Severity comes from the aggregate item: it is always >= any per-IP item of the same user
    global_score = aggregate_attrs.get('globalCounts')

    if global_score is None:
        return

    severity = scoring.get_severity(int(global_score))
    logger.info(f"Severity evaluation completed: {severity}")

    if severity not in ["CRITICAL", "HIGH"]:
        return

    # SOAR runs for every critical event: remediation must not depend on the alert dedupe below.
    # The payload keeps the per-IP identity, because defensiveActions are recorded on the per-IP item.
    if event_name in scoring.CRITICAL_CONFIG_EVENTS:
        lambda_client.invoke(
            FunctionName=os.environ.get('SOAR_RESPONSE_FUNCTION_NAME'),
            InvocationType='Event',
            Payload=json.dumps({
                'user_arn': user_arn,
                'source_ip': source_ip,
                'event_name': event_name,
                'trail_name': trail_name,
                'key_id': key_id
                })
        )

    if not claim_alert(table, aggregate_key, severity):
        logger.info("Alert skipped: already sent at this severity in the current window")
        return

    ip_count = len(aggregate_attrs.get('sourceIPs') or [])
    fired = sorted(aggregate_attrs.get('firedSequences') or [])
    sequence_line = f"Correlation rules fired: {', '.join(fired)}\n" if fired else ""
    alert_time = time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())

    message = (
        f"SIEM Lite Alert - {severity} severity\n"
        f"{'=' * 40}\n\n"
        f"User: {user_arn}\n"
        f"Source IPs seen in the window: {ip_count}\n"
        f"Current source IP: {source_ip}\n"
        f"Accumulated score (all source IPs): {global_score}\n"
        f"{sequence_line}"
        f"Detected at: {alert_time}\n\n"
        f"This is a real-time alert based on activity accumulated within the current "
        f"15-minute detection window. A full incident report, including MITRE ATT&CK "
        f"mapping and AI-generated context, will follow once the window closes. "
        f"Only one alert per severity level is sent per user and window.\n"
    )

    sns.publish(
        TopicArn=alert_topic_arn,
        Message=message,
        Subject=f"SIEM Lite Alert: {severity} incident - {user_arn.split('/')[-1]}"
    )
    logger.info("SNS alert published successfully")


def lambda_handler(event, context):
    try:
        # Extracting relevant information from the event
        source = event['source']
        event_name = event['detail']['eventName']
        event_source = event['detail']['eventSource']
        event_time = event['detail']['eventTime']
        aws_region = event['detail']['awsRegion']
        source_ip = event['detail']['sourceIPAddress']
        user_identity = event['detail']['userIdentity']
        userName = user_identity.get('userName')  # assumed roles and root don't have it
        userARN = user_identity['arn']

        # Denied calls are logged with requestParameters set to null, so the key can exist with no value: `or {}` covers both cases
        request_parameters = event['detail'].get('requestParameters') or {}

        # Trail Name if required for StopLogging
        trail_name = request_parameters.get('name')

        # KeyId if required for DisableKey and ScheduleKeyDeletion
        key_id = request_parameters.get('keyId')

        table_name = os.environ.get('THRESHOLD_TABLE_NAME')
        table = dynamodb.Table(table_name)

        item_key = {
            'userIdentity': userARN,
            'sourceIPAddress': source_ip
        }
        aggregate_key = {
            'userIdentity': userARN,
            'sourceIPAddress': scoring.AGGREGATE_SK
        }

        current_timestamp = int(time.time())
        is_critical = event_name in scoring.CRITICAL_CONFIG_EVENTS

        if 'errorCode' in event['detail']:
            branch_attr = 'actionCounts'

            # Rule 3: behavior multiplier on the action weight
            multiplier = get_behavior_multiplier(user_identity, event_time, source_ip, is_critical)
            increment = behavior_baseline.apply_multiplier(scoring.ACTION_WEIGHTS.get(event_name, 40), multiplier)
        else:
            branch_attr = 'configChanges'

            # Rule 3: only critical actions add score, so the baseline is only read here
            increment = None
            if is_critical:
                multiplier = get_behavior_multiplier(user_identity, event_time, source_ip, is_critical)
                increment = behavior_baseline.apply_multiplier(scoring.ACTION_WEIGHTS.get(event_name, 0), multiplier)

        # The multiplier is computed once, so the per-IP and the aggregate item get the same increment
        record_event(table, item_key, branch_attr, event_name, increment, event_source, aws_region, current_timestamp)
        aggregate_attrs = record_event(
            table, aggregate_key, branch_attr, event_name, increment, event_source, aws_region, current_timestamp,
            source_ip_set={source_ip}, return_values='ALL_NEW'
        )
        aggregate_attrs = apply_bonuses(table, aggregate_key, aggregate_attrs)

        process_severity(table, aggregate_key, aggregate_attrs, userARN, source_ip, event_name, trail_name, key_id)

    except Exception as e:
        logger.error(f"Error in lambda_handler: {str(e)}")
        metrics.emit_error("detection")
        return {
            'message': 'Internal Server Error'
        }
