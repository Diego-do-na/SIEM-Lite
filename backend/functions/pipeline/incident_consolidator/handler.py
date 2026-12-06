import os
import logging
import time
import uuid
import boto3
from boto3.dynamodb.types import TypeDeserializer

from shared import scoring, mitre, correlation, metrics

deserializer = TypeDeserializer()
dynamodb = boto3.resource('dynamodb')

bedrock_runtime = boto3.client('bedrock-runtime', region_name=os.environ['AWS_REGION'], config=boto3.session.Config(
    connect_timeout=5,
    read_timeout=15,
    retries={'max_attempts': 1}
))
BEDROCK_MODEL_ID = os.environ.get('BEDROCK_MODEL_ID')

logger = logging.getLogger()
logger.setLevel(logging.INFO)

def deserialize_item(dynamodb_json):
    return {k: deserializer.deserialize(v) for k, v in dynamodb_json.items()}

def build_prompt(severity, duration, mitre_techniques, action_counts, config_changes, source_ip, defensive_actions, source_ips=None, fired_sequences=None):
    actions_summary = ", ".join(
        f"{action} (x{details.get('count', 0)})"
        for action, details in {**action_counts, **config_changes}.items()
    ) or "no actions recorded"

    techniques_summary = ", ".join(mitre_techniques) if mitre_techniques else "no technique mapped"

    if defensive_actions:
        defensive_summary = "; ".join(
            f"{a['action']} ({'successful' if a.get('success') else 'failed'}: {a.get('detail', 'no detail')})"
            for a in defensive_actions
        )
    else:
        defensive_summary = "no automated action taken"

    if source_ips:
        # Correlated incident: the same user from several IPs. The automated response lives on the per-IP incidents
        source_line = (
            f"- Source IPs: {', '.join(source_ips)}\n"
            f"- Note: this activity came from {len(source_ips)} different source IPs of the same user (possible IP rotation). "
            f"The per-IP incidents carry the details of the automated response, so none is listed here.\n"
        )
    else:
        source_line = f"- Source IP: {source_ip}\n"

    if fired_sequences:
        # Rules the detection matched on the whole window, named with their meaning so the model can use them
        sequences_line = "- Correlation rules fired: " + "; ".join(
            f"{rule_id} ({correlation.meaning_of(rule_id)})" for rule_id in fired_sequences
        ) + "\n"
    else:
        sequences_line = ""

    return f"""You are a security analyst reviewing an incident already classified by an automated detection system. Generate a brief report with this structure, in **three short, separate paragraphs** (1-2 sentences each, no headers or bullet points):

Paragraph 1: what happened (summarize the activity pattern, don't list every event).
Paragraph 2: why it's notable given the context (severity, duration, volume) and what threat technique it represents (use the MITRE technique name, not just the code).
Paragraph 3: what automated response the system took (if any) and a concrete, actionable recommendation for the security team, considering whether that response already mitigated part of the risk or still requires manual intervention.

Strict rules:
- Don't repeat raw numbers without interpreting them.
- Don't invent information that isn't in the data.
- Be concise: prioritize precision over length.

Incident data:
- Severity: {severity}
- Activity duration: {duration} seconds
{source_line}- MITRE ATT&CK techniques involved: {techniques_summary}
- Actions observed: {actions_summary}
{sequences_line}- Automated response executed: {defensive_summary}"""

def getBedrockInsight(severity, duration, mitre_techniques, action_counts, config_changes, source_ip, defensive_actions, source_ips=None, fired_sequences=None):
    prompt = build_prompt(severity, duration, mitre_techniques, action_counts, config_changes, source_ip, defensive_actions, source_ips, fired_sequences)
    try:
        response = bedrock_runtime.converse(
            modelId = BEDROCK_MODEL_ID,
            messages = [{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig = {"maxTokens": 400, "temperature": 0.3}
        )
        return response['output']['message']['content'][0]['text']
    except Exception as e:
        logger.error(f"Bedrock invocation failed: {str(e)}")
        return "Insight unavailable: automated generation failed. Review the incident manually."


def lambda_handler(event, context):
    incident_table_name = os.environ.get('INCIDENT_TABLE_NAME')
    incident_table = dynamodb.Table(incident_table_name)

    for record in event['Records']:
        try:
            old_image = record['dynamodb']['OldImage']
            item = deserialize_item(old_image)

            # The per-user aggregate item becomes an incident when several IPs took part, or when a
            # sequence/diversity bonus fired. With one IP and no bonus the per-IP incident says everything
            is_aggregate = item.get('sourceIPAddress') == scoring.AGGREGATE_SK
            source_ips = sorted(item.get('sourceIPs') or []) if is_aggregate else []
            fired_sequences = sorted(item.get('firedSequences') or []) if is_aggregate else []
            if is_aggregate and len(source_ips) < 2 and not fired_sequences:
                logger.info("Aggregate item skipped: single source IP and no bonus, covered by the per-IP incident")
                continue
            # One IP with bonuses: the incident names that IP and is marked as a sequence. The per-IP incident
            # of the same window still exists (lower score, carries the SOAR record); both items expire on their own
            single_ip_sequence = is_aggregate and len(source_ips) < 2
            source_ip = source_ips[0] if single_ip_sequence and source_ips else item.get('sourceIPAddress')

            first_seen = int(item.get('firstSeen', 0))
            last_seen = int(item.get('lastSeen', 0))
            duration = last_seen - first_seen

            global_score = int(item.get('globalCounts', 0))
            severity = scoring.get_severity(global_score)

            mitre_techniques = mitre.get_mitre_techniques(item)
            action_score_breakdown = mitre.get_action_score_breakdown(item)

            # Add the defensive actions to the incident record for auditing purposes
            # (a correlated incident has none: the response is recorded on the per-IP items)
            defensive_actions = [] if is_aggregate else item.get('defensiveActions', [])

            incident_id = str(uuid.uuid4())

            insights = getBedrockInsight(
                severity, duration, mitre_techniques,
                item.get('actionCounts', {}), item.get('configChanges', {}),
                source_ip, defensive_actions, source_ips if len(source_ips) > 1 else None, fired_sequences
            )

            incident = {
                'severity': severity,
                'timestamp': int(time.time()),
                'incidentId': incident_id,
                'userIdentity': item.get('userIdentity'),
                'sourceIPAddress': item.get('sourceIPAddress'),
                'globalScore': global_score,
                'firstSeen': first_seen,
                'lastSeen': last_seen,
                'duration': duration,
                'defensiveActions': defensive_actions,
                'mitreTechniques': mitre_techniques,
                'actionCounts': item.get('actionCounts', {}),
                'configChanges': item.get('configChanges', {}),
                'actionScores': action_score_breakdown,
                'insights': insights
            }
            if is_aggregate and single_ip_sequence:
                incident['sourceIPAddress'] = source_ip
                incident['sourceIPs'] = source_ips
                incident['correlation'] = 'sequence'
            elif is_aggregate:
                incident['sourceIPAddress'] = 'MULTIPLE'
                incident['sourceIPs'] = source_ips
                incident['correlation'] = 'ip-rotation'
            if fired_sequences:
                incident['firedSequences'] = fired_sequences
                incident['bonuses'] = item.get('bonuses', {})

            incident_table.put_item(Item=incident)

            logger.info(f"Incident consolidated and stored: severity={severity}, duration={duration}s")

        except Exception as e:
            logger.error(f"Error processing record: {str(e)}")
            metrics.emit_error("incident_consolidator")