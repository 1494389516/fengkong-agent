"""Regression tests for case review label eligibility and scope identity contract."""
import ast
import unittest
from pathlib import Path

from agent import case_review

ROOT = Path(__file__).resolve().parent.parent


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

    def test_scope_identity_tuple_matches_between_core_and_investigations(self):
        def extract_scope_identity_exprs(rel_path):
            tree = ast.parse((ROOT / rel_path).read_text(encoding="utf-8"))
            exprs = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Attribute) and target.attr == "_scope_identity":
                            if isinstance(node.value, ast.Tuple):
                                exprs.append(ast.dump(node.value))
                        elif isinstance(target, ast.Name) and target.id == "identity":
                            if isinstance(node.value, ast.IfExp) and isinstance(node.value.body, ast.Tuple):
                                exprs.append(ast.dump(node.value.body))
            return exprs

        core_exprs = extract_scope_identity_exprs("agent/core.py")
        inv_exprs = extract_scope_identity_exprs("agent/investigations.py")
        self.assertTrue(core_exprs, "expected identity tuple in agent/core.py")
        self.assertTrue(inv_exprs, "expected _scope_identity tuple in agent/investigations.py")
        self.assertEqual(core_exprs[0], inv_exprs[0])


if __name__ == "__main__":
    unittest.main()
