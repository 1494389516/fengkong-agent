"""Retrieval grader regressions; no network/model dependency."""
import unittest

from agent.rag.grader import grade_retrieval
from agent.rag.workflow import begin_search, finish_search, retrieval_audit
from agent.rag.reporting import claim_evidence_audit
import json


def hit(text, section="实现与信号含义", caveats=""):
    return {
        "title": "DebuggerDetector 调试器检测",
        "detector_ids": ["DebuggerDetector"],
        "section": section,
        "text": text,
        "caveats": caveats,
        "applicability": "iOS reviewed detector documentation",
    }


class RetrievalGraderRegression(unittest.TestCase):
    def _state(self, counter_status='ok', grade='rewrite_required'):
        state = {'event_evidence_loaded': True, 'snapshot': {}}
        begin_search(state, {'query': 'support', 'purpose': 'support'})
        finish_search(state, {'status': 'ok', 'hits': [{'chunk_id': 's'}],
                              'retrieval_grade': {'status': 'pass'}})
        begin_search(state, {'query': 'counter', 'purpose': 'counterevidence'})
        finish_search(state, {'status': counter_status,
                              'hits': [{'chunk_id': 'c'}] if counter_status == 'ok' else [],
                              'retrieval_grade': {'status': grade}})
        return state

    def test_rejected_counter_material_cannot_be_balanced(self):
        audit = retrieval_audit(self._state())
        self.assertEqual(audit['outcome'], 'counterevidence_insufficient')
        self.assertEqual(audit['counterevidence_status'], 'completed_low_quality')
        self.assertEqual(audit['material_sufficiency'], 'insufficient')
        summary = json.dumps({'verdict': 'evidence_gap', 'claims': [], 'missing_evidence': [],
                              'recommended_next_step': '补充证据'})
        _, report_audit = claim_evidence_audit(summary, {}, {}, audit)
        self.assertIn('retrieval material insufficient; preserve the evidence gap',
                      report_audit['workflow_issues'])

    def test_no_match_is_completed_but_not_balanced(self):
        audit = retrieval_audit(self._state(counter_status='no_match'))
        self.assertEqual(audit['outcome'], 'counterevidence_no_match')
        self.assertTrue(audit['counterevidence_search_performed'])
        self.assertFalse(audit['counterevidence_hit'])

    def test_successful_rewrite_can_recover_sufficiency(self):
        state = self._state()
        begin_search(state, {'query': 'better counter', 'purpose': 'counterevidence'})
        finish_search(state, {'status': 'ok', 'hits': [{'chunk_id': 'c2'}],
                              'retrieval_grade': {'status': 'pass'}})
        self.assertEqual(retrieval_audit(state)['outcome'], 'balanced')

    def test_ungraded_legacy_hits_do_not_claim_sufficiency(self):
        audit = retrieval_audit(self._state(grade=''))
        self.assertEqual(audit['outcome'], 'counterevidence_insufficient')
        self.assertEqual(audit['counterevidence_status'], 'completed_ungraded')

    def test_good_counterevidence_does_not_validate_bad_support(self):
        state = self._state(grade='pass')
        state['retrieval_trace'][0]['retrieval_grade'] = 'rewrite_required'
        self.assertEqual(retrieval_audit(state)['outcome'], 'retrieval_insufficient')

    def test_pending_counter_search_does_not_claim_completion(self):
        state = self._state(grade='pass')
        begin_search(state, {'query': 'unfinished counter', 'purpose': 'counterevidence'})
        audit = retrieval_audit(state)
        self.assertEqual(audit['outcome'], 'retrieval_incomplete')
        self.assertEqual(audit['counterevidence_status'], 'incomplete')

    def test_passes_auditable_match(self):
        grade = grade_retrieval(
            "DebuggerDetector 调试器检测原理",
            [hit("DebuggerDetector 检查调试器附加状态。")])
        self.assertEqual(grade["status"], "pass")
        self.assertGreater(grade["query_term_coverage"], 0)
        self.assertFalse(grade["semantic_relevance_verified"])

    def test_no_match_requests_rewrite(self):
        grade = grade_retrieval("未知信号", [])
        self.assertEqual(grade["status"], "rewrite_required")
        self.assertEqual(grade["reason"], "no_match")

    def test_unrelated_hit_is_rejected(self):
        grade = grade_retrieval(
            "跨境洗钱团伙确认",
            [hit("DebuggerDetector 检查调试器附加状态。")])
        self.assertEqual(grade["status"], "rewrite_required")
        self.assertEqual(grade["reason"], "no_lexical_bridge")

    def test_counterevidence_requires_boundary_material(self):
        missing = grade_retrieval(
            "DebuggerDetector 调试器",
            [hit("DebuggerDetector 检查调试器附加状态。")],
            purpose="counterevidence")
        self.assertEqual(missing["reason"], "counterevidence_not_found")
        found = grade_retrieval(
            "DebuggerDetector 调试器",
            [hit("合法开发调试也可能命中。", section="误报与能力边界",
                 caveats="不能单独证明欺诈。")],
            purpose="counterevidence")
        self.assertEqual(found["status"], "pass")
        self.assertTrue(found["counterevidence_signal"])


if __name__ == "__main__":
    unittest.main()
