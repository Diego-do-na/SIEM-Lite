import os
import re
import time
import json
import logging
from collections import Counter
from datetime import datetime, timedelta, timezone

import boto3

from shared import incident_query, metrics
from shared.mitre import TECHNIQUE_NAMES

athena = boto3.client('athena')
sns = boto3.client('sns')
s3 = boto3.client('s3')
cache_table = boto3.resource('dynamodb').Table(os.environ['CACHE_TABLE_NAME'])
bedrock_runtime = boto3.client('bedrock-runtime', region_name=os.environ['AWS_REGION'], config=boto3.session.Config(
    connect_timeout=5,
    read_timeout=15,
    retries={'max_attempts': 1}
))

logger = logging.getLogger()
logger.setLevel(logging.INFO)

ATHENA_DATABASE = os.environ.get('ATHENA_DATABASE')
ATHENA_TABLE = os.environ.get('ATHENA_TABLE')
ATHENA_PARQUET_TABLE = os.environ.get('ATHENA_PARQUET_TABLE')
ATHENA_OUTPUT_LOCATION = os.environ.get('ATHENA_OUTPUT_LOCATION')
ATHENA_WORKGROUP = os.environ.get('ATHENA_WORKGROUP', 'primary')
SNS_TOPIC_ARN = os.environ.get('SNS_TOPIC_ARN')
BEDROCK_MODEL_ID = os.environ.get('BEDROCK_MODEL_ID')
REPORTS_BUCKET = os.environ.get('REPORTS_BUCKET')

WINDOW_SECONDS = 7 * 24 * 3600
REPORT_VERSION = 1
NARRATIVE_KEYS = ('overview', 'patterns', 'recommendation')
MAX_NARRATIVE_CHARS = 1500
FALLBACK_SENTENCE = "Summary unavailable: automated generation failed. Review the incident data manually in Athena."
EMPTY_WEEK_NARRATIVE = {
    'overview': "No incidents were recorded in the last 7 days.",
    'patterns': "There were no repeat source IPs or MITRE ATT&CK techniques to report.",
    'recommendation': "No action needed.",
}
POLL_INTERVAL_SECONDS = 1
MAX_POLL_ATTEMPTS = 25  # ~25s max wait for the query


def build_query(since_epoch, now_epoch, watermark):
    # Compacted days come from Parquet, newer days from JSON; every branch filters on the `day` partition column
    source = incident_query.incidents_source(
        'incidentid, severity, globalscore, sourceipaddress, mitretechniques, "timestamp"',
        incident_query.to_day(since_epoch), incident_query.to_day(now_epoch), watermark,
        ATHENA_TABLE, ATHENA_PARQUET_TABLE, extra_where=f'"timestamp" >= {since_epoch}'
    )
    return (
        f'SELECT incidentid, severity, globalscore, sourceipaddress, mitretechniques, "timestamp" '
        f'FROM {source} AS i'
    )


def run_athena_query(since_epoch):
    query = build_query(since_epoch, int(time.time()), incident_query.get_watermark(cache_table))

    response = athena.start_query_execution(
        QueryString=query,
        WorkGroup=ATHENA_WORKGROUP,
        QueryExecutionContext={'Database': ATHENA_DATABASE},
        ResultConfiguration={'OutputLocation': ATHENA_OUTPUT_LOCATION}
    )
    query_execution_id = response['QueryExecutionId']

    for _ in range(MAX_POLL_ATTEMPTS):
        status = athena.get_query_execution(QueryExecutionId=query_execution_id)
        state = status['QueryExecution']['Status']['State']

        if state == 'SUCCEEDED':
            return get_all_rows(query_execution_id)
        elif state in ('FAILED', 'CANCELLED'):
            reason = status['QueryExecution']['Status'].get('StateChangeReason', 'unknown')
            raise RuntimeError(f"Athena query {state}: {reason}")

        time.sleep(POLL_INTERVAL_SECONDS)

    raise TimeoutError("Athena query did not complete in time")


def get_all_rows(query_execution_id):
    rows = []
    paginator = athena.get_paginator('get_query_results')
    for page in paginator.paginate(QueryExecutionId=query_execution_id):
        for row in page['ResultSet']['Rows']:
            rows.append([col.get('VarCharValue', '') for col in row['Data']])

    if not rows:
        return []

    header = rows[0]
    return [dict(zip(header, row)) for row in rows[1:]]


def build_aggregates(incidents):
    severity_counts = Counter(i['severity'] for i in incidents)
    ip_counts = Counter(i['sourceipaddress'] for i in incidents if i.get('sourceipaddress') and i['sourceipaddress'] != 'MULTIPLE')

    technique_counts = Counter()
    for i in incidents:
        raw = i.get('mitretechniques', '')
        # Athena returns array<varchar> as a bracketed string, e.g. "[T1562.008, T1485]"
        techniques = [t.strip() for t in raw.strip('[]').split(',') if t.strip()]
        technique_counts.update(techniques)

    return {
        'total': len(incidents),
        'by_severity': dict(severity_counts),
        'top_ips': ip_counts.most_common(5),
        'top_techniques': technique_counts.most_common(5),
    }


def technique_label(code):
    name = TECHNIQUE_NAMES.get(code)
    return f"{code} {name}" if name else code


def build_prompt(aggregates):
    severity_summary = ", ".join(f"{k}: {v}" for k, v in aggregates['by_severity'].items()) or "none"
    ip_summary = ", ".join(f"{ip} (x{count})" for ip, count in aggregates['top_ips']) or "none"
    technique_summary = ", ".join(f"{technique_label(t)} (x{count})" for t, count in aggregates['top_techniques']) or "none"

    return f"""You are a security analyst writing a weekly executive summary for a SOC team, based on aggregated incident statistics (not raw incident data). Answer with one JSON object and nothing else, with exactly these three keys, each a short plain text paragraph (1-2 sentences):

"overview": overall volume and severity distribution this week.
"patterns": notable patterns, such as repeat source IPs and dominant MITRE ATT&CK techniques (use technique names, not just codes).
"recommendation": one concrete recommendation for the team based on these patterns.

Strict rules:
- Output only the JSON object: no markdown, no code fences, no text before or after it.
- Inside the values: plain text only, no markdown, no asterisks, no headers, no bullet points.
- Don't infer the actor's intent or motives; describe only what the data shows.
- Don't invent information not present in the data.
- Be concise: prioritize precision over length.

Weekly aggregate data:
- Total incidents: {aggregates['total']}
- Severity breakdown: {severity_summary}
- Top source IPs: {ip_summary}
- Top MITRE techniques: {technique_summary}"""


def clean_text(value):
    # The report is plain text: drop markdown leftovers and bound the length
    text = re.sub(r'[*#`]+', '', str(value))
    return re.sub(r'\s+', ' ', text).strip()[:MAX_NARRATIVE_CHARS]


def fallback_narrative(overview=FALLBACK_SENTENCE):
    return {'overview': overview, 'patterns': '', 'recommendation': ''}


def parse_narrative(text):
    # The model is asked for JSON, but may wrap it in a code fence or ignore the format.
    # JSON first; otherwise the paragraphs of the text; never an exception
    try:
        start, end = text.find('{'), text.rfind('}')
        data = json.loads(text[start:end + 1])
        if isinstance(data, dict):
            # Missing or non-text keys become empty sections; the others are kept
            narrative = {k: clean_text(data[k]) if isinstance(data.get(k), str) else '' for k in NARRATIVE_KEYS}
            return narrative if any(narrative.values()) else fallback_narrative()
    except (ValueError, TypeError, AttributeError):
        pass

    paragraphs = [clean_text(p) for p in re.split(r'\n\s*\n', str(text))]
    paragraphs = [p for p in paragraphs if p]
    if not paragraphs:
        return fallback_narrative()
    if len(paragraphs) == 1:
        return fallback_narrative(paragraphs[0])
    return {
        'overview': paragraphs[0],
        'patterns': paragraphs[1],
        'recommendation': ' '.join(paragraphs[2:]),
    }


def get_bedrock_narrative(aggregates):
    prompt = build_prompt(aggregates)
    try:
        response = bedrock_runtime.converse(
            modelId=BEDROCK_MODEL_ID,
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": 600, "temperature": 0.3}
        )
        return parse_narrative(response['output']['message']['content'][0]['text'])
    except Exception as e:
        logger.error(f"Bedrock invocation failed: {type(e).__name__}")
        return fallback_narrative()


def narrative_text(narrative):
    return "\n\n".join(narrative[k] for k in NARRATIVE_KEYS if narrative.get(k))


def window_dates(now_epoch):
    # The 7-day window ends now: its last day is today (UTC) and it covers 7 calendar days
    end = datetime.fromtimestamp(now_epoch, tz=timezone.utc).date()
    return end - timedelta(days=6), end


def build_report(aggregates, narrative, now_epoch):
    start, end = window_dates(now_epoch)
    return {
        'version': REPORT_VERSION,
        'periodStart': start.isoformat(),
        'periodEnd': end.isoformat(),
        'generatedAt': datetime.fromtimestamp(now_epoch, tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'total': aggregates['total'],
        'bySeverity': {s: aggregates['by_severity'].get(s, 0) for s in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')},
        'topIps': [{'ip': ip, 'count': count} for ip, count in aggregates['top_ips']],
        'topTechniques': [
            {'id': t, 'name': TECHNIQUE_NAMES.get(t), 'count': count} for t, count in aggregates['top_techniques']
        ],
        'narrative': {k: narrative.get(k, '') for k in NARRATIVE_KEYS},
        'model': BEDROCK_MODEL_ID if aggregates['total'] else None,
    }


def put_report(report):
    # The renderer Lambda is triggered by this object and writes report.pdf next to it
    s3.put_object(
        Bucket=REPORTS_BUCKET,
        Key=f"reports/{report['periodEnd']}/report.json",
        Body=json.dumps(report, indent=2).encode('utf-8'),
        ContentType='application/json'
    )


def build_no_activity_message():
    return (
        "SIEM Lite - Weekly Security Report\n\n"
        "No incidents were recorded in the last 7 days. No action needed."
    )


def build_report_message(aggregates, narrative_block):
    severity_lines = "\n".join(f"  - {k}: {v}" for k, v in aggregates['by_severity'].items())
    ip_lines = "\n".join(f"  - {ip}: {count}" for ip, count in aggregates['top_ips']) or "  - none"
    technique_lines = "\n".join(f"  - {t}: {count}" for t, count in aggregates['top_techniques']) or "  - none"

    return f"""SIEM Lite - Weekly Security Report

Total incidents: {aggregates['total']}

By severity:
{severity_lines}

Top source IPs:
{ip_lines}

Top MITRE techniques:
{technique_lines}

Summary:
{narrative_block}"""


def lambda_handler(event, context):
    now_epoch = int(time.time())
    since_epoch = now_epoch - WINDOW_SECONDS

    incidents = run_athena_query(since_epoch)
    logger.info(f"Athena returned {len(incidents)} incidents for the last 7 days")

    if not incidents:
        aggregates = {'total': 0, 'by_severity': {}, 'top_ips': [], 'top_techniques': []}
        narrative = dict(EMPTY_WEEK_NARRATIVE)
        message = build_no_activity_message()
    else:
        aggregates = build_aggregates(incidents)
        narrative = get_bedrock_narrative(aggregates)
        message = build_report_message(aggregates, narrative_text(narrative))

    report = build_report(aggregates, narrative, now_epoch)
    try:
        put_report(report)
        logger.info("Report data written to the reports bucket")
        message += f"\n\nPDF report: available in the dashboard under Reports ({report['periodEnd']})."
    except Exception as e:
        # The e-mail is still the main delivery, so it goes out without the PDF line
        logger.error(f"Writing the report failed: {type(e).__name__}")
        metrics.emit_error('weekly_summary')

    sns.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject="SIEM Lite - Weekly Security Report",
        Message=message
    )

    logger.info("Weekly report published to SNS")
    return {"statusCode": 200, "body": "Report sent"}
