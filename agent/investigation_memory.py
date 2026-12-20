"""Bounded, structured memory for repeated risk investigations.

Memory is reconstructed from prior durable tasks in the same tenant/app/entity
scope. Raw LLM summaries and claim prose are intentionally excluded so previous
generated text cannot become instructions in a later investigation.
"""
import json
import math
import hashlib


def _finite_number(value):
    return value if type(value) in (int, float) and math.isfinite(value) else None


def empty_investigation_memory():
    return {
        "schema_version": 2, "entries": [], "sources": [], "count": 0,
        "raw_text_included": False,
        "interpretation": "Prior structured outcomes only; not current evidence and not an execution signal.",
    }


def memory_prompt_context(memory):
    """Keep local provenance IDs/digests out of the model prompt."""
    return {key: memory[key] for key in
            ("entries", "count", "raw_text_included", "interpretation")}


def load_investigation_memory(db, snapshot, limit=3):
    if type(limit) is not int or not 1 <= limit <= 10:
        raise ValueError("memory limit must be 1..10")
    required = ("tenant_id", "app_id", "entity_ref", "case_id", "as_of")
    if any(key not in snapshot for key in required):
        raise ValueError("snapshot lacks memory scope")
    anchor = _finite_number(snapshot['as_of'])
    if anchor is None:
        raise ValueError("memory as_of must be finite")

    rows = db.execute(
        "SELECT c.case_id,t.task_id,t.snapshot,t.result FROM cases c "
        "JOIN investigation_tasks t ON t.case_id=c.case_id "
        "WHERE c.tenant=? AND c.app=? AND c.entity=? AND c.case_id<>? "
        "AND t.status='success' ORDER BY "
        "CASE WHEN json_valid(t.snapshot) THEN json_extract(t.snapshot,'$.as_of') END DESC, c.rowid DESC",
        (snapshot["tenant_id"], snapshot["app_id"], snapshot["entity_ref"],
         snapshot["case_id"]),
    )

    memory = empty_investigation_memory()
    for case_id, task_id, old_snapshot_raw, result_raw in rows:
        try:
            old_snapshot = json.loads(old_snapshot_raw)
            result = json.loads(result_raw)
        except Exception:
            continue
        if not isinstance(old_snapshot, dict) or not isinstance(result, dict):
            continue
        if any(old_snapshot.get(key) != snapshot[key]
               for key in ("tenant_id", "app_id", "entity_ref")):
            continue
        old_as_of = _finite_number(old_snapshot.get("as_of"))
        available_at = _finite_number(result.get("completed_at"))
        if (old_as_of is None or available_at is None or old_as_of >= anchor
                or available_at < old_as_of or available_at > anchor):
            continue  # Older events do not imply their conclusions existed then.
        decision = old_snapshot.get("decision") if isinstance(old_snapshot.get("decision"), dict) else {}
        report = result.get("investigation_report") if isinstance(result.get("investigation_report"), dict) else {}
        claim_audit = result.get("claim_evidence_audit") if isinstance(result.get("claim_evidence_audit"), dict) else {}
        retrieval = result.get("retrieval_audit") if isinstance(result.get("retrieval_audit"), dict) else {}
        citation = result.get("knowledge_citation_audit")
        support = result.get("claim_support_audit")
        if (claim_audit.get("status") != "structurally_grounded"
                or claim_audit.get("unsupported_claim_indexes") != []
                or claim_audit.get("workflow_issues") != []
                or not isinstance(citation, dict)
                or citation.get("status") not in ("references_present", "no_citations")
                or not isinstance(support, dict)
                or support.get("status") not in ("semantic_review_required", "not_applicable")):
            continue  # Successful execution does not imply a valid report.
        from .rag.reporting import parse_investigation_report
        report, _ = parse_investigation_report(json.dumps(report))
        if report is None or retrieval.get("outcome") not in ("balanced", "not_used"):
            continue
        entry = {
            "as_of": old_as_of,
            "available_at": available_at,
            "decision_action": decision.get("action") if decision.get("action") in
                ("pass", "review", "reject", "deny", "challenge") else "unknown",
            "investigation_verdict": report.get("verdict") if report.get("verdict") in
                ("evidence_gap", "needs_review", "risk_supported", "benign_explanation_supported")
                else "unknown",
            "retrieval_outcome": retrieval.get("outcome", "unknown"),
            "claim_count": claim_audit.get("claim_count", 0)
                if type(claim_audit.get("claim_count", 0)) is int else 0,
            "unsupported_claim_count": len(claim_audit.get("unsupported_claim_indexes", []))
                if isinstance(claim_audit.get("unsupported_claim_indexes", []), list) else 0,
        }
        score = _finite_number(decision.get("risk_score"))
        if score is None:
            score = _finite_number(decision.get("model_score"))
        if score is None:
            score = _finite_number(decision.get("combine_score"))
        if score is not None:
            entry["risk_score"] = score
        memory["entries"].append(entry)
        memory["sources"].append({"case_id": case_id, "task_id": task_id,
                                  "result_digest": hashlib.sha256(result_raw.encode()).hexdigest()})
        if len(memory["entries"]) >= limit:
            break
    memory["count"] = len(memory["entries"])
    return memory
