"""Server-enforced state for bounded corrective retrieval investigations."""
import re


PURPOSES = frozenset(('interpretation', 'support', 'counterevidence'))
ATTEMPT_REASONS = frozenset(('initial', 'no_match', 'low_relevance',
                             'missing_counterevidence', 'broaden_terms'))
MAX_KNOWLEDGE_SEARCHES = 3


def _search_limit(snapshot):
    value = snapshot.get('budget', {}).get('max_knowledge_searches', MAX_KNOWLEDGE_SEARCHES)
    if type(value) is not int or not 1 <= value <= 5:
        raise ValueError('max_knowledge_searches must be 1..5')
    return value


def begin_search(state, arguments):
    """Reserve an attempt before retrieval; duplicate and excess attempts fail closed."""
    if not state.get('event_evidence_loaded'):
        raise PermissionError('read event evidence before knowledge retrieval')
    purpose = arguments.setdefault('purpose', 'interpretation')
    reason = arguments.setdefault('attempt_reason', 'initial')
    if purpose not in PURPOSES:
        raise ValueError('invalid knowledge search purpose')
    if reason not in ATTEMPT_REASONS:
        raise ValueError('invalid knowledge search attempt reason')
    query = arguments.get('query')
    normalized = re.sub(r'\s+', ' ', query.strip()).casefold() if isinstance(query, str) else ''
    signature = [normalized, arguments.get('platform', ''),
                 sorted(arguments.get('detector_ids') or []),
                 arguments.get('sdk_version', '')]
    history = state.setdefault('retrieval_trace', [])
    used = sum(row.get('status') != 'rejected_duplicate' for row in history)
    if any(row.get('signature') == signature for row in history):
        history.append({'attempt': used + 1, 'purpose': purpose,
                        'attempt_reason': reason, 'status': 'rejected_duplicate',
                        'query_digest': _query_digest(normalized)})
        raise PermissionError('duplicate knowledge search; rewrite or stop')
    limit = _search_limit(state['snapshot'])
    if used >= limit:
        raise PermissionError('knowledge search budget exhausted')
    history.append({'attempt': used + 1, 'purpose': purpose,
                    'attempt_reason': reason, 'status': 'pending',
                    'query_digest': _query_digest(normalized), 'signature': signature})
    return history[-1]


def finish_search(state, result=None, error=''):
    history = state.setdefault('retrieval_trace', [])
    row = next((item for item in reversed(history) if item.get('status') == 'pending'), None)
    if row is None:
        return
    if error:
        row.update(status='error', error_type=error)
        return
    result = result if isinstance(result, dict) else {'status': 'error'}
    hits = result.get('hits', [])
    grade = result.get('retrieval_grade') if isinstance(result.get('retrieval_grade'), dict) else {}
    row.update(status=result.get('status', 'error'), mode=result.get('mode', ''),
               hit_count=len(hits), hit_ids=[hit.get('chunk_id') for hit in hits[:10]],
               warning=bool(result.get('warning')),
               retrieval_grade=grade.get('status', ''),
               retrieval_grade_score=grade.get('score'),
               retrieval_grade_reason=grade.get('reason', ''))


def record_event_evidence(state, result):
    registry = {}
    event_id = result.get('event_id')
    if isinstance(event_id, str) and event_id:
        registry['event:' + event_id] = {'kind': 'event_fact'}
    decision_id = result.get('decision_id')
    if isinstance(decision_id, str) and decision_id:
        registry['decision:' + decision_id] = {'kind': 'recorded_decision'}
    for observation in result.get('sdk_observations', []):
        if isinstance(observation, dict) and isinstance(observation.get('evidence_id'), str):
            registry['sdk:' + observation['evidence_id']] = {'kind': 'sdk_observation'}
            for signal in observation.get('sdk_signal_evidence', {}).get('signals', []):
                ref = signal.get('ref')
                if isinstance(ref, str):
                    registry[ref] = {'kind': 'sdk_signal', 'trust': 'client_reported'}
    state['event_evidence_loaded'] = True
    state['event_evidence_registry'] = registry
    return [{'ref': ref, **metadata} for ref, metadata in registry.items()]


def retrieval_audit(state):
    rows = []
    for source in state.get('retrieval_trace', []):
        row = {key: value for key, value in source.items() if key != 'signature'}
        rows.append(row)
    attempted = [row for row in rows if row['status'] != 'rejected_duplicate']
    completed = [row for row in attempted if row['status'] in ('ok', 'no_match')]
    failed = [row for row in attempted if row['status'] not in ('ok', 'no_match', 'pending')]
    counter_attempted = [row for row in attempted if row['purpose'] == 'counterevidence']
    purposes = sorted({row['purpose'] for row in completed})
    matched = any(row.get('hit_count', 0) for row in completed)
    counter_rows = [row for row in completed if row['purpose'] == 'counterevidence']
    counter_matched = any(row.get('hit_count', 0) for row in counter_rows)
    # Execution and evidence quality are separate contracts. A completed search
    # can be empty, ungraded, or explicitly rejected by the retrieval grader.
    usable = [row for row in completed
              if row.get('hit_count', 0) and row.get('retrieval_grade') == 'pass']
    counter_usable = any(row['purpose'] == 'counterevidence' for row in usable)
    support_usable = any(row['purpose'] != 'counterevidence' for row in usable)
    if not attempted:
        counter_status = 'not_applicable'
    elif not counter_attempted:
        counter_status = 'not_checked'
    elif not counter_rows or any(row['status'] not in ('ok', 'no_match') for row in counter_attempted):
        counter_status = 'incomplete'
    elif counter_usable:
        counter_status = 'completed_match'
    elif not counter_matched:
        counter_status = 'completed_no_match'
    elif any(row.get('hit_count', 0) and row.get('retrieval_grade') == 'rewrite_required'
             for row in counter_rows):
        counter_status = 'completed_low_quality'
    else:
        counter_status = 'completed_ungraded'
    if not rows:
        outcome = 'not_used'
    elif counter_attempted and not counter_rows:
        outcome = 'counterevidence_incomplete'
    elif failed or any(row['status'] == 'pending' for row in attempted):
        outcome = 'retrieval_incomplete'
    elif support_usable and counter_usable:
        outcome = 'balanced'
    elif matched and counter_status == 'completed_no_match':
        outcome = 'counterevidence_no_match'
    elif matched and counter_status in ('completed_low_quality', 'completed_ungraded'):
        outcome = 'counterevidence_insufficient'
    elif matched and not support_usable:
        outcome = 'retrieval_insufficient'
    elif matched:
        outcome = 'counterevidence_not_checked'
    elif len(attempted) >= _search_limit(state['snapshot']):
        outcome = 'exhausted_no_match'
    else:
        outcome = 'knowledge_gap'
    return {'outcome': outcome, 'attempts': rows, 'attempt_count': len(attempted),
            'completed_successfully': len(completed), 'failed_count': len(failed),
            'counterevidence_attempted': bool(counter_attempted),
            'counterevidence_failed': any(row['purpose'] == 'counterevidence' for row in failed),
            'max_attempts': _search_limit(state['snapshot']), 'purposes': purposes,
            'counterevidence_status': counter_status,
            'usable_hit_attempt_count': len(usable),
            'material_sufficiency': ('lexically_usable' if outcome == 'balanced' else
                                     'not_applicable' if outcome == 'not_used' else 'insufficient'),
            'semantic_relevance_verified': False,
            'counterevidence_search_performed': bool(counter_rows),
            'counterevidence_hit': counter_matched}


def _query_digest(value):
    import hashlib
    return hashlib.sha256(value.encode()).hexdigest()[:16]
