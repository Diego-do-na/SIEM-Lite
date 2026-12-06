# Sequence rules and the action diversity bonus. They are evaluated on the per-user aggregate item only
# (the same user from any IP), never on per-IP items, and each rule adds its bonus at most once per window.
# Rules are data: a new chain is a new entry here, no change in the detection Lambda.

# Rule 1 configuration events that the sequence rules look at
EVASION_TRAIL = {'StopLogging', 'DeleteTrail', 'UpdateTrail'}
EVASION_KEY = {'DisableKey', 'ScheduleKeyDeletion'}

# 'recon-then-change': this many denied calls (any action) before a config change
RECON_DENIED_CALLS = 5

# id -> bonus, MITRE techniques, one-line meaning (the meaning goes to the Bedrock prompt and the dashboard)
SEQUENCE_RULES = {
    'sg-open-ingress': {
        'bonus': 200,
        'techniques': ['T1562.007'],
        'meaning': 'A security group was created and then opened with an ingress rule (possible exposure of a host).',
    },
    'defense-evasion-chain': {
        'bonus': 200,
        'techniques': ['T1562.008', 'T1485'],
        'meaning': 'Several ways to blind CloudTrail were used together with key disabling or deletion (planned defense evasion).',
    },
    'recon-then-change': {
        'bonus': 150,
        'techniques': [],
        'meaning': 'Repeated denied calls (probing for permissions) were followed by a configuration change.',
    },
}

# Number of distinct action names -> (bonus, id). Each tier is added once per window.
DIVERSITY_TIERS = [
    (3, 60, 'diversity-3'),
    (5, 100, 'diversity-5'),
]
DIVERSITY_MEANING = 'The user used many different kinds of actions in one window (broad activity, not one repeated call).'


def is_diversity(rule_id):
    return rule_id.startswith('diversity-')


def bonus_label(rule_id):
    # Name of a bonus line in the score breakdown
    return ('diversity:' if is_diversity(rule_id) else 'sequence:') + rule_id


def meaning_of(rule_id):
    if is_diversity(rule_id):
        return DIVERSITY_MEANING
    return SEQUENCE_RULES.get(rule_id, {}).get('meaning', '')


def techniques_for(rule_ids):
    found = set()
    for rule_id in rule_ids or []:
        found.update(SEQUENCE_RULES.get(rule_id, {}).get('techniques', []))
    return sorted(found)


def _stamps(group, name):
    return [int(t) for t in ((group.get(name) or {}).get('timestamps') or [])]


def _first(group, name):
    # Time of the first call of an action, or None if it was never seen
    stamps = _stamps(group, name)
    return min(stamps) if stamps else None


def _last(group, name):
    stamps = _stamps(group, name)
    return max(stamps) if stamps else None


def evaluate(aggregate):
    # Returns [(rule_id, bonus)] for every rule that holds on this snapshot of the aggregate item
    # and is not recorded yet. The caller still has to claim each one with a conditional write:
    # two events can see the same snapshot.
    action_counts = aggregate.get('actionCounts') or {}
    config = aggregate.get('configChanges') or {}
    already = set(aggregate.get('firedSequences') or [])
    hits = []

    # Equal seconds count as "followed by": a script creates and opens a group within one second
    created = _first(config, 'CreateSecurityGroup')
    opened = _first(config, 'AuthorizeSecurityGroupIngress')
    if created is not None and opened is not None and created <= opened:
        hits.append('sg-open-ingress')

    if len(EVASION_TRAIL & set(config)) >= 2 and EVASION_KEY & set(config):
        hits.append('defense-evasion-chain')

    # The fifth denied call must come before (or at the same second as) the latest config change
    denied = sorted(t for name in action_counts for t in _stamps(action_counts, name))
    changes = [t for t in (_last(config, name) for name in config) if t is not None]
    if len(denied) >= RECON_DENIED_CALLS and changes and denied[RECON_DENIED_CALLS - 1] <= max(changes):
        hits.append('recon-then-change')

    distinct = len(set(action_counts) | set(config))
    for needed, _, rule_id in DIVERSITY_TIERS:
        if distinct >= needed:
            hits.append(rule_id)

    bonuses = {rule_id: rule['bonus'] for rule_id, rule in SEQUENCE_RULES.items()}
    bonuses.update({rule_id: bonus for _, bonus, rule_id in DIVERSITY_TIERS})
    return [(rule_id, bonuses[rule_id]) for rule_id in hits if rule_id not in already]
