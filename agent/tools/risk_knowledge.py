"""Read-only RAG tools; dataset and task scope are server-owned."""
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from . import tool
from .datasource import data_dir
from .capability import investigation_state
from agent.rag.store import search


@tool('search_risk_knowledge',
      '检索检测原理、误报条件和已复核案例。返回 [K:chunk_id] 引用；相关度不是风险概率。'
      '只接受信号/现象描述，不传账号、IP、设备标识。知识不能替代事件事实。',
      {'type': 'object', 'properties': {
          'query': {'type': 'string', 'description': '检测项或待解释现象，最长2000字符'},
          'platform': {'type': 'string', 'enum': ['', 'ios', 'android']},
          'detector_ids': {'type': 'array', 'items': {'type': 'string'}},
          'sdk_version': {'type': 'string', 'description': '已确认的major.minor.patch，未知留空'},
          'as_of': {'type': 'string', 'description': '带时区ISO时间；任务中由服务端覆盖'},
          'purpose': {'type': 'string', 'enum': ['interpretation', 'support', 'counterevidence'],
                      'description': '本次检索在调查中的用途'},
          'attempt_reason': {'type': 'string', 'enum': ['initial', 'no_match', 'low_relevance',
                              'missing_counterevidence', 'broaden_terms'],
                             'description': '首次检索或改写查询的原因'},
          'top_k': {'type': 'integer', 'minimum': 1, 'maximum': 10}},
       'required': ['query']})
def search_risk_knowledge(query, platform='', detector_ids=None, sdk_version='', as_of='',
                          purpose='interpretation', attempt_reason='initial', top_k=5):
    from agent.rag.embeddings import configured_embedder
    state = investigation_state()
    extra = {}
    if state:
        snapshot = state['snapshot']
        if 'knowledge_index_digest' not in snapshot:
            raise PermissionError('legacy task lacks knowledge snapshot; reissue task')
        as_of = datetime.fromtimestamp(snapshot['as_of'], timezone.utc).isoformat()
        extra = {'exclude_case_id': snapshot['case_id'],
                 'expected_digest': snapshot['knowledge_index_digest'], 'allow_archive': True}
    # A missing provider configuration must not disable the offline knowledge tool.
    warnings = []
    try:
        embedder = configured_embedder()
    except Exception:
        embedder = None
        warnings.append('embedding configuration invalid; lexical retrieval available')
    try:
        from agent.rag.cross_encoder import configured_reranker
        reranker = configured_reranker()
    except Exception:
        reranker = None
        warnings.append('cross-encoder configuration invalid; deterministic reranker available')
    config_warning = '; '.join(warnings)
    try:
        result = search(query, platform=platform, detector_ids=detector_ids, sdk_version=sdk_version,
                        as_of=as_of, top_k=top_k, embedder=embedder, reranker=reranker,
                        public_only=True, **extra)
    except Exception as exc:
        if state:
            from agent.rag.workflow import finish_search
            finish_search(state, error=type(exc).__name__)
        raise
    if config_warning:
        result['warning'] = ((result.get('warning', '') + '; ') if result.get('warning') else '') + config_warning

    from agent.rag.grader import grade_retrieval
    retrieval_grade = grade_retrieval(query, result.get('hits', []), purpose=purpose)
    result['retrieval_grade'] = retrieval_grade
    if state:
        from agent.rag.workflow import finish_search
        finish_search(state, result=result)
        trace = state['retrieval_trace'][-1]
        result.update(purpose=purpose, attempt=trace['attempt'], attempt_reason=attempt_reason,
                      remaining_attempts=max(0, state['snapshot']['budget'].get('max_knowledge_searches', 3)
                                             - sum(r.get('status') != 'rejected_duplicate'
                                                   for r in state['retrieval_trace'])))
        result['next_action'] = (
            'review_hits_and_check_counterevidence'
            if retrieval_grade['status'] == 'pass'
            else 'rewrite_query_or_report_knowledge_gap'
        )
        citations = state.setdefault('knowledge_citations', {})
        support_material = state.setdefault('knowledge_support_material', {})
        for hit in result['hits']:
            entry = {k: hit[k] for k in
                ('chunk_id', 'source', 'section', 'content_hash', 'known_at', 'reviewed_at', 'applicability')}
            old = citations.get(hit['chunk_id'], {})
            entry['retrieval_purposes'] = sorted(set(old.get('retrieval_purposes', [])) | {purpose})
            citations[hit['chunk_id']] = entry
            # Internal-only material for post-generation support screening. It is
            # not copied into the persisted citation registry or tool metadata.
            support_material[hit['chunk_id']] = {k: hit.get(k, '') for k in
                ('title', 'section', 'text', 'caveats', 'applicability')}
    return result


@tool('get_event_evidence',
      '按业务event_id读取已落库的事件、决策及关联SDK观测。只读，不重新评分；'
      '任务中只能查询绑定事件。SDK签名证明来源，不证明真人。',
      {'type': 'object', 'properties': {'event_id': {'type': 'string'}}, 'required': ['event_id']})
def get_event_evidence(event_id):
    from ..storage import online_available, online_reader, table_names
    if not isinstance(event_id, str) or not event_id or len(event_id) > 256:
        raise ValueError('invalid event_id')
    from agent.tenancy import current_context
    state = investigation_state()
    ctx = current_context()
    path = data_dir() / 'online.sqlite3'
    if state:
        frozen = state['snapshot'].get('event_evidence')
        if frozen is not None:
            import copy
            if frozen['event_id'] != event_id:
                raise PermissionError('event outside investigation snapshot')
            result = copy.deepcopy(frozen)
            from agent.rag.workflow import record_event_evidence
            result['evidence_registry'] = record_event_evidence(state, result)
            return result
        record = state['snapshot']['decision']
        expected = record.get('business_event_id') or record['event'].get('event_id')
        if event_id != expected:
            raise PermissionError('event outside investigation snapshot')
    else:
        if ctx is None:
            raise PermissionError('authenticated tenant/app context required')
        if not online_available():
            return {'status': 'not_found', 'event_id': event_id}
        with closing(online_reader()) as db:
            row = db.execute('SELECT record FROM decisions WHERE tenant=? AND app=? AND event_id=?',
                             (ctx.tenant, ctx.app, event_id)).fetchone()
        if not row:
            return {'status': 'not_found', 'event_id': event_id}
        record = json.loads(row[0])
    event = record['event']
    observations, missing = [], []
    refs = event.get('evidence_refs', [])
    if refs and ctx and online_available():
        with closing(online_reader()) as db:
            exists = 'evidence' in table_names(db)
            for ref in refs[:10]:
                row = db.execute('SELECT observation,received_at FROM evidence WHERE evidence_id=? AND tenant=? AND app=?',
                                 (ref, ctx.tenant, ctx.app)).fetchone() if exists else None
                if row and (not state or row[1] <= state['snapshot']['as_of']):
                    observation = json.loads(row[0])
                    from agent.sdk_signal_evidence import legacy_projection
                    projection = observation.setdefault('sdk_signal_evidence', legacy_projection())
                    for signal in projection.get('signals', []):
                        signal['ref'] = 'sdk:' + ref + ':signal:' + str(signal['signal_index'])
                    observations.append(observation)
                else:
                    missing.append(ref)
    else:
        missing = refs[:10]
    result = {'status': 'ok', 'event_id': event_id, 'decision_id': record.get('decision_id'),
            'event': event, 'recorded_decision': {k: record[k] for k in
                ('action', 'reason', 'reasons', 'reason_codes', 'rules', 'hits',
                 'policy_version', 'strategy_version', 'model_version',
                 'model_score', 'combine_score', 'evaluated_at', 'degraded') if k in record},
            'sdk_observations': observations, 'missing_evidence_refs': missing,
            'omitted_evidence_count': max(0, len(refs) - 10),
            'limitations': ['SDK signals are bounded client-reported measurements, not server-verified detections. Missing, empty, partial or unavailable signals never establish a clean device. Raw evidence text is withheld.',
                            'Recorded decisions and client measurements are not confirmed fraud labels.']}
    if state:
        from agent.rag.workflow import record_event_evidence
        result['evidence_registry'] = record_event_evidence(state, result)
    return result
