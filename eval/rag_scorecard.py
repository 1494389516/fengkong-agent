"""RAG evaluation scorecard for risk investigations.

Inspired by claim-level RAG evaluation practice, but intentionally dependency-free.
It separates retrieval quality, grounding/workflow quality and leakage/security
probes. Synthetic fixtures validate the evaluator contract; real investigation
JSONL can be supplied with --investigations for actual Agent-output metrics.

Usage:
  python -m eval.rag_scorecard
  python -m eval.rag_scorecard --investigations out/investigations.jsonl
"""
import argparse
import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

from agent.rag.store import ingest, search, tokens


def _load_jsonl(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip()]


def _mean(values):
    return sum(values) / len(values) if values else None


def _term_set(text):
    return {term for term in tokens(text or "") if len(term) > 1}


def retrieval_metrics(corpus="knowledge"):
    basic = _load_jsonl("eval/rag/cases.jsonl")
    hard = _load_jsonl("eval/rag/hard_cases.jsonl")
    context_cases = _load_jsonl("eval/rag/context_cases.jsonl")
    rows = []
    context_recalls = []
    with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"FK_DATA_DIR": directory}):
        ingest(corpus)
        for suite, cases in (("basic", basic), ("hard", hard)):
            for case in cases:
                result = search(case["query"], platform=case["platform"], top_k=5)
                ids = [hit["knowledge_id"] for hit in result["hits"]]
                expected = case["expected_knowledge_id"]
                rank = next((i + 1 for i, value in enumerate(ids) if value == expected), None) if expected else None
                section_ok = None
                if expected and case.get("expected_section"):
                    section_ok = bool(result["hits"] and
                                      result["hits"][0]["knowledge_id"] == expected and
                                      result["hits"][0]["section"] == case["expected_section"])
                rows.append({
                    "suite": suite, "query": case["query"], "expected": expected,
                    "rank": rank, "negative_empty": (not ids) if expected is None else None,
                    "section_top1": section_ok,
                })

        for case in context_cases:
            result = search(case["query"], platform=case["platform"], top_k=5)
            actual = {(hit["knowledge_id"], hit["section"]) for hit in result["hits"]}
            expected = {tuple(item) for item in case["expected_chunks"]}
            context_recalls.append(len(actual & expected) / len(expected) if expected else 1.0)

        # PIT leakage probe: checked-in knowledge is newer than this historical anchor.
        pit = search("DebuggerDetector", platform="ios",
                     as_of="2026-01-01T00:00:00+00:00", top_k=5)
        # Cross-platform isolation is a second deterministic leakage boundary.
        platform = search("DebuggerDetector", platform="android", top_k=5)

    positives = [r for r in rows if r["expected"]]
    negatives = [r for r in rows if r["expected"] is None]
    hard_positive = [r for r in rows if r["suite"] == "hard" and r["expected"]]
    return {
        "fixture_kind": "synthetic retrieval benchmark; not incident validation",
        "query_count": len(rows),
        "positive_count": len(positives),
        "negative_count": len(negatives),
        "hit_at_1": _mean([r["rank"] == 1 for r in positives]),
        "hit_at_5": _mean([r["rank"] is not None and r["rank"] <= 5 for r in positives]),
        "mrr_at_5": _mean([1.0 / r["rank"] if r["rank"] and r["rank"] <= 5 else 0.0 for r in positives]),
        "negative_rejection_rate": _mean([r["negative_empty"] for r in negatives]),
        "hard_section_top1": _mean([r["section_top1"] for r in hard_positive
                                     if r["section_top1"] is not None]),
        "context_recall_at_5": _mean(context_recalls),
        "context_recall_case_count": len(context_recalls),
        "pit_future_knowledge_blocked": not pit["hits"],
        "cross_platform_leakage_blocked": not platform["hits"],
    }


def investigation_metrics(records):
    """Aggregate already-produced investigation results without re-judging text."""
    if not records:
        return {
            "record_count": 0,
            "note": "No real investigation outputs supplied; generator metrics are not claimed.",
        }
    report_valid = []
    citation_valid = []
    structural_grounding = []
    counter_complete = []
    lexical_bridge = []
    semantic_verified = []
    unsupported_rates = []
    gold_context_recall = []
    answer_relevance_proxy = []
    from agent.rag.reporting import parse_investigation_report
    counter_status_counts = {}
    counter_material = []
    for row in records:
        row = row if isinstance(row, dict) else {}
        report = row.get("investigation_report")
        report, _ = parse_investigation_report(json.dumps(report, ensure_ascii=False))
        def audit(name):
            value = row.get(name)
            return value if isinstance(value, dict) else {}
        claim_audit = audit("claim_evidence_audit")
        citation = audit("knowledge_citation_audit")
        retrieval = audit("retrieval_audit")
        support = audit("claim_support_audit")
        report_valid.append(report is not None)
        citation_valid.append(
            citation["status"] == "references_present"
            if citation.get("status") in ("references_present", "invalid_references") else None)
        claims = claim_audit.get("claims")
        claims = claims if isinstance(claims, list) else []
        expected_count = len(report["claims"]) if report else 0
        audited = (expected_count > 0 and len(claims) == expected_count
                   and claim_audit.get("claim_count") == expected_count
                   and claim_audit.get("status") in
                       ("structurally_grounded", "workflow_incomplete", "unsupported_claims")
                   and all(isinstance(c, dict) and type(c.get("structurally_supported")) is bool
                           and type(c.get("index")) is int for c in claims)
                   and {c["index"] for c in claims} == set(range(expected_count)))
        structural_grounding.append(
            _mean([c["structurally_supported"] for c in claims]) if audited else None)
        # v3 reports workflow completion separately from lexical sufficiency.
        counter_status = retrieval.get("counterevidence_status")
        known_counter = {"not_applicable", "not_checked", "incomplete", "completed_match",
                         "completed_no_match", "completed_low_quality", "completed_ungraded"}
        if counter_status not in known_counter:
            counter_status = {
                "not_used": "not_applicable", "counterevidence_not_checked": "not_checked",
                "counterevidence_incomplete": "incomplete", "retrieval_incomplete": "incomplete",
                "balanced": "completed_ungraded", "counterevidence_no_match": "completed_no_match",
                "counterevidence_insufficient": "completed_low_quality",
                "knowledge_gap": "not_checked", "exhausted_no_match": "not_checked",
            }.get(retrieval.get("outcome"), "unknown")
        counter_status_counts[counter_status] = counter_status_counts.get(counter_status, 0) + 1
        counter_complete.append(counter_status.startswith("completed_")
                                if counter_status not in ("unknown", "not_applicable") else None)
        counter_material.append(counter_status == "completed_match"
                                if counter_status in ("completed_match", "completed_no_match",
                                                      "completed_low_quality") else None)
        support_claims = support.get("claims")
        support_claims = [c for c in support_claims if isinstance(c, dict)] if isinstance(support_claims, list) else []
        lexical_bridge.append(
            _mean([c["status"] == "semantic_review_required" for c in support_claims
                   if c.get("knowledge_ids") and c.get("status") in
                   ("no_lexical_bridge", "semantic_review_required")]))
        semantic_verified.append(support.get("semantic_entailment_verified")
                                 if type(support.get("semantic_entailment_verified")) is bool else None)
        unsupported_rates.append(
            _mean([not c["structurally_supported"] for c in claims]) if audited else None)

        gold = row.get("gold_evidence_refs")
        if isinstance(gold, list) and gold:
            expected = {str(value).removeprefix("[K:").removesuffix("]") for value in gold}
            retrieved_ids = {
                hit_id
                for attempt in (retrieval.get("attempts") or []) if isinstance(attempt, dict)
                for hit_id in attempt.get("hit_ids", [])
                if isinstance(hit_id, str)
            }
            gold_context_recall.append(len(expected & retrieved_ids) / len(expected))

        evaluation_query = row.get("evaluation_query")
        if isinstance(evaluation_query, str) and evaluation_query.strip() and isinstance(report, dict):
            answer = " ".join(
                claim.get("statement", "") for claim in report.get("claims", [])
                if isinstance(claim, dict)
            )
            q_terms = _term_set(evaluation_query)
            a_terms = _term_set(answer)
            answer_relevance_proxy.append(len(q_terms & a_terms) / max(1, len(q_terms)))

    def present(values):
        return [v for v in values if v is not None]

    return {
        "record_count": len(records),
        "report_parse_rate": _mean(report_valid),
        "citation_reference_validity_rate": _mean(present(citation_valid)),
        "citation_evaluated_record_count": len(present(citation_valid)),
        "citation_evaluation_coverage": len(present(citation_valid)) / len(records),
        "structurally_grounded_claim_rate": _mean(present(structural_grounding)),
        "structural_evaluated_record_count": len(present(structural_grounding)),
        "structural_evaluation_coverage": len(present(structural_grounding)) / len(records),
        "counterevidence_workflow_complete_rate": _mean(present(counter_complete)),
        "counterevidence_evaluated_record_count": len(present(counter_complete)),
        "counterevidence_evaluation_coverage": len(present(counter_complete)) / len(records),
        "counterevidence_status_counts": counter_status_counts,
        "counterevidence_lexical_sufficiency_rate": _mean(present(counter_material)),
        "knowledge_lexical_bridge_rate": _mean(present(lexical_bridge)),
        "structurally_unsupported_claim_rate": _mean(present(unsupported_rates)),
        "aggregation_note": "Claim rates are macro averages over evaluated reports; missing audits and zero claims are not passes. No-citation records are not applicable to citation validity. Semantic correctness is not measured.",
        "gold_context_recall": _mean(gold_context_recall),
        "gold_context_recall_record_count": len(gold_context_recall),
        "answer_relevance_lexical_proxy": _mean(answer_relevance_proxy),
        "answer_relevance_record_count": len(answer_relevance_proxy),
        "answer_relevance_note": (
            "Lexical query-to-claim coverage only; this is not a semantic relevance judge."
        ),
        "semantic_entailment_verified_rate": _mean(present(semantic_verified)),
        "semantic_status_record_count": len(present(semantic_verified)),
        "semantic_entailment_note": (
            "Expected to remain 0 until an independently evaluated entailment/contradiction model is added."
        ),
    }


def contract_fixture_metrics():
    """Check that bad grounding is detected; this is evaluator QA, not Agent quality."""
    from agent.rag.reporting import claim_evidence_audit, citation_audit
    from agent.rag.support import audit_report_support

    retrieved = {"k1": {
        "chunk_id": "k1", "source": "fixture", "section": "误报与能力边界",
        "content_hash": "fixture", "known_at": "2026-01-01T00:00:00+00:00",
        "reviewed_at": "2026-01-01T00:00:00+00:00", "applicability": "fixture",
        "retrieval_purposes": ["counterevidence"],
    }}
    material = {"k1": {
        "title": "调试器与断点检测", "section": "误报与能力边界",
        "text": "合法开发调试也可能命中。", "caveats": "不能单独证明欺诈。",
        "applicability": "synthetic evaluator fixture",
    }}
    event_registry = {"event:e1": {"kind": "event_fact"}}
    retrieval = {"outcome": "balanced", "failed_count": 0}

    good = {
        "verdict": "needs_review",
        "claims": [
            {"statement": "事件存在已记录事实，需要结合其他证据判断。",
             "role": "finding", "event_evidence": ["event:e1"],
             "knowledge_citations": [], "confidence": "medium"},
            {"statement": "合法开发调试也可能命中，不能单独证明欺诈。",
             "role": "counterevidence", "event_evidence": [],
             "knowledge_citations": ["[K:k1]"], "confidence": "medium"},
        ],
        "missing_evidence": ["独立行为证据"],
        "recommended_next_step": "人工复核",
    }
    good_text = json.dumps(good, ensure_ascii=False)
    _, good_claim = claim_evidence_audit(good_text, retrieved, event_registry, retrieval)
    good_support = audit_report_support(good, material)
    good_citation = citation_audit(good_text, retrieved)

    bad_unknown = dict(good)
    bad_unknown["claims"] = [
        {"statement": "未知引用不应通过。",
         "role": "finding", "event_evidence": ["event:missing"],
         "knowledge_citations": ["[K:missing]"], "confidence": "high"}
    ]
    bad_unknown_text = json.dumps(bad_unknown, ensure_ascii=False)
    _, bad_claim = claim_evidence_audit(
        bad_unknown_text, retrieved, event_registry, retrieval)
    bad_citation = citation_audit(bad_unknown_text, retrieved)

    bad_unrelated = dict(good)
    bad_unrelated["claims"] = [
        {"statement": "该账号已经完成跨境洗钱并确认团伙身份。",
         "role": "counterevidence", "event_evidence": [],
         "knowledge_citations": ["[K:k1]"], "confidence": "high"}
    ]
    bad_support = audit_report_support(bad_unrelated, material)

    checks = {
        "valid_fixture_accepted": (
            good_claim["status"] in ("structurally_grounded", "workflow_incomplete")
            and good_citation["status"] == "references_present"
            and not good_support["no_lexical_bridge_claim_indexes"]
        ),
        "unknown_evidence_detected": bad_claim["status"] == "unsupported_claims",
        "unknown_citation_detected": bad_citation["status"] == "invalid_references",
        "lexical_gap_detected": bad_support["status"] == "lexical_gap",
    }
    return {"fixture_kind": "synthetic evaluator-contract QA", **checks,
            "contract_accuracy": _mean(list(checks.values()))}


def evaluate(investigations=None):
    retrieval = retrieval_metrics()
    contract = contract_fixture_metrics()
    generator = investigation_metrics(investigations or [])
    return {
        "schema_version": 3,
        "interpretation": (
            "Retriever metrics use synthetic checked-in queries. Generator metrics are reported only "
            "when real investigation outputs are explicitly supplied. No metric here is fraud-model quality."
        ),
        "retriever": retrieval,
        "grounding_evaluator_contract": contract,
        "generator_grounding": generator,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--investigations", help="JSONL of completed investigation result objects")
    parser.add_argument("--output", help="optional scorecard JSON path")
    parser.add_argument("--gate", action="store_true",
                        help="fail on checked-in retrieval/evaluator contract regression")
    args = parser.parse_args()
    records = _load_jsonl(args.investigations) if args.investigations else []
    scorecard = evaluate(records)
    text = json.dumps(scorecard, ensure_ascii=False, indent=2)
    print(text)
    if args.output:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8")
    if args.gate:
        r = scorecard["retriever"]
        c = scorecard["grounding_evaluator_contract"]
        required = (
            r["hit_at_5"] == 1.0
            and r["negative_rejection_rate"] == 1.0
            and r["hard_section_top1"] == 1.0
            and r["pit_future_knowledge_blocked"]
            and r["cross_platform_leakage_blocked"]
            and c["contract_accuracy"] == 1.0
        )
        return 0 if required else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
