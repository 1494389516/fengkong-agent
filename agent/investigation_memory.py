"""Bounded, structured memory for repeated risk investigations.

Memory is read once when a task is created and pinned in its snapshot. It comes from
prior durable tasks in the same tenant/app/entity scope. Raw LLM summaries and claim prose are intentionally excluded so previous
generated text cannot become instructions in a later investigation.
"""
from .storage import json_text, order_column
import hashlib
import json
import math
import os
import time


_PUBLIC_WORDS = {
    "investigation_status": ("success", "needs_human"),
    "decision_action": ("pass", "review", "reject", "deny", "challenge", "unknown"),
    "investigation_verdict": ("evidence_gap", "needs_review", "risk_supported",
                              "benign_explanation_supported", "unknown"),
    "label_source": ("model_suggestion", "human_review", "human_arbitration"),
    "review_status": ("unreviewed", "pending", "disputed", "insufficient", "confirmed"),
    "human_verdict": ("confirmed_risk", "benign"),
}
_PUBLIC_NUMBERS = ("as_of", "completed_at", "risk_score", "claim_count", "unsupported_claim_count")


def _finite_number(value):
    return value if type(value) in (int, float) and math.isfinite(value) else None


def empty_investigation_memory():
    return {
        "entries": [],
        "sources": [],
        "count": 0,
        "raw_text_included": False,
        "interpretation": "Prior structured outcomes only; not current evidence and not an execution signal.",
    }


def memory_prompt_context(memory):
    """Local case and task ids stay out of the model prompt."""
    return {k: v for k, v in memory.items() if k != "sources"}


def load_investigation_memory(db, snapshot, limit=3):
    if type(limit) is not int or not 1 <= limit <= 10:
        raise ValueError("memory limit must be 1..10")
    required = ("tenant_id", "app_id", "entity_ref", "case_id", "as_of")
    if any(key not in snapshot for key in required):
        raise ValueError("snapshot lacks memory scope")
    if _finite_number(snapshot["as_of"]) is None:
        raise ValueError("memory as_of must be finite")
    # An older event does not mean its conclusion existed yet, so completion time counts too.
    rows = db.execute(
        "SELECT c.case_id,t.task_id,t.status,t.snapshot,t.result FROM cases c "
        "JOIN investigation_tasks t ON t.case_id=c.case_id "
        "WHERE c.tenant=? AND c.app=? AND c.entity=? AND c.case_id<>? AND t.status='success' "
        "AND CAST(" + json_text(db, "snapshot", "as_of") + " AS DOUBLE PRECISION)<? "
        "AND CAST(" + json_text(db, "result", "completed_at") + " AS DOUBLE PRECISION)<=? "
        + _order(db),
        (snapshot["tenant_id"], snapshot["app_id"], snapshot["entity_ref"],
         snapshot["case_id"], snapshot["as_of"], snapshot["as_of"]))
    memory = empty_investigation_memory()
    for entry, source in _entries(db, rows, snapshot["as_of"], limit):
        memory["entries"].append(entry)
        memory["sources"].append(source)
    memory["count"] = len(memory["entries"])
    return memory


def investigation_history(uid, limit=3):
    """Latest investigations of one account for the interactive agent, or None when not allowed.

    Pinned investigation tasks already carry their own memory and must not see newer results.
    """
    from .investigations import _db
    from .storage import postgres
    from .tenancy import current_context
    from .tools.capability import get_scope, investigation_state
    from .tools.datasource import agent_state_dir
    context, scope = current_context(), get_scope()
    if investigation_state() is not None:
        return None
    if context is not None:
        if "cases.read" not in context.permissions:
            return None
        context.require("cases.read")  # 权限还在但凭证过期时报错
        where, params = "c.tenant=? AND c.app=?", [context.tenant, context.app]
    elif scope is not None and scope.expires_at <= time.time():
        raise PermissionError("request scope expired")
    elif scope is not None and not os.environ.get("FK_AUTH_CONFIG"):
        where, params = "c.tenant=?", [scope.tenant]
    else:
        return None
    if not postgres() and not (agent_state_dir() / "investigations.sqlite3").exists():
        return []
    db = _db(readonly=True)
    try:
        rows = db.execute(
            "SELECT c.case_id,t.task_id,t.status,t.snapshot,t.result FROM cases c "
            "JOIN investigation_tasks t ON t.case_id=c.case_id WHERE " + where +
            " AND c.entity=? AND t.status IN ('success','needs_human') " + _order(db), [*params, uid])
        return [entry for entry, _ in _entries(db, rows, time.time(), limit)]
    finally:
        db.close()


def public_history(value):
    """Outbound projection: only known words, finite numbers and booleans reach the model."""
    if not isinstance(value, list):
        return []
    return [{k: v for k, v in entry.items() if k in _PUBLIC_WORDS and v in _PUBLIC_WORDS[k]
             or k in _PUBLIC_NUMBERS and _finite_number(v) is not None
             or k == "human_confirmed" and type(v) is bool}
            for entry in value[:10] if isinstance(entry, dict)]


def _order(db):
    return "ORDER BY c.bucket DESC, " + order_column(db, "c") + " DESC, " + order_column(db, "t") + " DESC"


def _entries(db, rows, as_of, limit):
    from .case_review import _review_state, eligible_label

    found = []
    seen_revisions = set()
    for case_id, task_id, status, old_snapshot_raw, result_raw in rows:
        try:
            old_snapshot = json.loads(old_snapshot_raw)
            result = json.loads(result_raw)
        except Exception:
            continue
        if not isinstance(old_snapshot, dict) or not isinstance(result, dict):
            continue
        revision_key = (case_id, old_snapshot.get('revision', 1))
        if revision_key in seen_revisions:
            continue
        old_as_of = _finite_number(old_snapshot.get("as_of"))
        if old_as_of is None:
            continue
        decision = old_snapshot.get("decision") if isinstance(old_snapshot.get("decision"), dict) else {}
        report = result.get("investigation_report") if isinstance(result.get("investigation_report"), dict) else {}
        claim_audit = result.get("claim_evidence_audit") if isinstance(result.get("claim_evidence_audit"), dict) else {}
        retrieval = result.get("retrieval_audit") if isinstance(result.get("retrieval_audit"), dict) else {}
        entry = {
            "as_of": old_as_of,
            "investigation_status": status,
            "recommendation_eligibility":result.get('recommendation_eligibility','unverified'),
            "evidence_status":result.get('evidence_status','unverified'),
            "label_source":"model_suggestion",
            "human_confirmed":False,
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
        # Review text never enters memory. Resolve only the revision's review set
        # visible at the new snapshot cutoff; immature/disputed labels stay unknown.
        review_state = _review_state(db, dict(old_snapshot, case_id=case_id), as_of=as_of)
        label = review_state['effective_label']
        entry['review_status'] = ('disputed' if review_state['disputed'] else
                                  'pending' if label else 'unreviewed')
        if label is not None and label.get('verdict') == 'insufficient':
            entry['review_status'] = 'insufficient'
        if label is not None and eligible_label(label, as_of):
            entry.update(human_verdict=label['verdict'], human_confirmed=True,
                         label_source=label['label_source'], review_status='confirmed',
                         reviewed_at=label['reviewed_at'], matures_at=label['matures_at'])
        seen_revisions.add(revision_key)
        score = _finite_number(decision.get("risk_score"))
        if score is not None:
            entry["risk_score"] = score
        completed_at = _finite_number(result.get("completed_at"))
        if completed_at is not None:
            entry["completed_at"] = completed_at
        found.append((entry, {"case_id": case_id, "task_id": task_id,
                              "result_digest": hashlib.sha256(result_raw.encode()).hexdigest()}))
        if len(found) >= limit:
            break
    return found
