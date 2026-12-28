"""Regression tests for case review label eligibility."""
import unittest

from agent import case_review


class InvestigationsAndReviewTests(unittest.TestCase):
    def test_eligible_label_enforces_maturity_dispute_and_human_source(self):
        base = {
            "label_source": "human_review",
            "disputed": False,
            "verdict": "confirmed_risk",
            "reviewed_at": 100.0,
            "matures_at": 200.0,
        }
        self.assertFalse(case_review.eligible_label(base, as_of=150.0))
        self.assertTrue(case_review.eligible_label(base, as_of=200.0))
        self.assertTrue(case_review.eligible_label(dict(base, label_source="human_arbitration"), as_of=200.0))
        self.assertFalse(case_review.eligible_label(dict(base, disputed=True), as_of=300.0))
        self.assertFalse(case_review.eligible_label(dict(base, verdict="insufficient"), as_of=300.0))
        self.assertFalse(case_review.eligible_label(dict(base, label_source="model_auto"), as_of=300.0))


if __name__ == "__main__":
    unittest.main()
