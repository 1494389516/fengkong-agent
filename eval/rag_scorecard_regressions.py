"""Scorecard denominator and missing-audit regressions, without model calls."""
import unittest

from eval.rag_scorecard import investigation_metrics


class ScorecardRegression(unittest.TestCase):
    def test_missing_record_is_not_a_pass(self):
        result = investigation_metrics([{}])
        self.assertEqual(result['report_parse_rate'], 0)
        for key in ('citation_reference_validity_rate', 'counterevidence_workflow_complete_rate',
                    'structurally_unsupported_claim_rate', 'semantic_entailment_verified_rate'):
            self.assertIsNone(result[key], key)
        self.assertEqual(result['citation_evaluation_coverage'], 0)
        self.assertEqual(result['structural_evaluation_coverage'], 0)
        self.assertEqual(result['counterevidence_status_counts'], {'unknown': 1})

    def test_missing_audits_do_not_dilute_failure_rate(self):
        result = investigation_metrics([
            {}, {'knowledge_citation_audit': {'status': 'invalid_references'}},
            {'knowledge_citation_audit': {'status': 'no_citations'}},
        ])
        self.assertEqual(result['citation_reference_validity_rate'], 0)
        self.assertEqual(result['citation_evaluated_record_count'], 1)
        self.assertEqual(result['citation_evaluation_coverage'], 1 / 3)

    def test_counterevidence_execution_and_quality_are_separate(self):
        result = investigation_metrics([
            {'retrieval_audit': {'counterevidence_status': 'completed_low_quality'}},
            {'retrieval_audit': {'outcome': 'counterevidence_not_checked'}},
            {'retrieval_audit': {'counterevidence_status': 'completed_no_match'}},
            {'retrieval_audit': {'outcome': 'not_used'}}, {},
        ])
        self.assertEqual(result['counterevidence_workflow_complete_rate'], 2 / 3)
        self.assertEqual(result['counterevidence_evaluated_record_count'], 3)
        self.assertEqual(result['counterevidence_lexical_sufficiency_rate'], 0)

    def test_invalid_report_and_unknown_status_are_not_passes(self):
        result = investigation_metrics([{'investigation_report': {},
                                        'knowledge_citation_audit': {'status': 'new_status'},
                                        'claim_support_audit': {'claims': [{'knowledge_ids': ['k']}]} }])
        self.assertEqual(result['report_parse_rate'], 0)
        self.assertIsNone(result['citation_reference_validity_rate'])
        self.assertIsNone(result['knowledge_lexical_bridge_rate'])

    def test_structural_rate_requires_complete_claim_audit(self):
        report = {'verdict': 'needs_review', 'claims': [
            {'statement': '事件存在，但需复核', 'role': 'finding', 'event_evidence': ['event:e'],
             'knowledge_citations': [], 'confidence': 'low'}],
            'missing_evidence': ['独立证据'], 'recommended_next_step': '人工复核'}
        row = {'investigation_report': report, 'claim_evidence_audit': {
            'status': 'unsupported_claims', 'claim_count': 1,
            'claims': [{'index': 0, 'structurally_supported': False}]}}
        result = investigation_metrics([row, {'investigation_report': report}, {}])
        self.assertEqual(result['structurally_unsupported_claim_rate'], 1)
        self.assertEqual(result['structural_evaluation_coverage'], 1 / 3)
        row['claim_evidence_audit']['claims'][0]['index'] = 2
        self.assertIsNone(investigation_metrics([row])['structurally_unsupported_claim_rate'])


if __name__ == '__main__':
    unittest.main()
