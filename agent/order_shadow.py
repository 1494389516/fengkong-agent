"""Audit-only order rules. They never reach the official decision or its inputs."""
import logging
import math

from .compute_budget import current_budget, feature_budget, sql_budget
from .storage import json_text

SHARED_DEVICE_MIN_ACCOUNTS = 3
SIGNUP_TO_ORDER_MAX_SECONDS = 5
MAX_DEVICE_ID_LENGTH = 256
MAX_SEEKS = 16
logger = logging.getLogger(__name__)


def evaluate(db, tenant, app, event):
    """Return the audit entry of one order. A failure is recorded, never raised."""
    result = {"version": 1, "hits": [], "account_status": "error", "device_status": "error"}
    try:
        with feature_budget(), sql_budget(db):
            hits = []
            account = _signup(event, hits)
            device = _device(db, tenant, app, event, hits)
        result.update(hits=hits, account_status=account, device_status=device,
                      device_trust=event.get("identity_trust") or "asserted")
    except Exception:
        logger.warning("order shadow rules failed", exc_info=True)
    return result


def _signup(event, hits):
    from .tools.datasource import account_record
    account = account_record(event["uid"])
    if not isinstance(account, dict):
        return "missing"
    registered = account.get("registered_at")
    if type(registered) not in (int, float) or not math.isfinite(registered) or registered > event["ts"]:
        return "invalid"
    if event["ts"] - registered <= SIGNUP_TO_ORDER_MAX_SECONDS:
        hits.append("ORDER_RIGHT_AFTER_SIGNUP")
    return "available"


def _device(db, tenant, app, event, hits):
    device = event.get("device_id")
    if not device or not device.strip():
        return "missing"
    if len(device) > MAX_DEVICE_ID_LENGTH:
        return "invalid"
    uid = json_text(db, "body", "uid")
    # Matches the events_device_account index: each seek reads one account's earliest event.
    # Character 257 keeps longer IDs from matching a 256-character one.
    query = ("SELECT " + uid + ",occurred_at FROM events WHERE tenant=? AND app=? AND "
             "substr(" + json_text(db, "body", "device_id") + ",1,257)=? AND " + uid + ">? "
             "ORDER BY " + uid + ",occurred_at LIMIT 1")
    accounts, cursor = {event["uid"]}, ""
    budget = current_budget()
    for _ in range(MAX_SEEKS):
        if budget is not None:
            budget.check()  # PostgreSQL's timeout covers each statement, not the whole loop.
        row = db.execute(query, (tenant, app, device, cursor)).fetchone()
        if row is None:
            return "available"
        cursor = row[0]
        if row[1] <= event["ts"]:
            accounts.add(cursor)
        if len(accounts) >= SHARED_DEVICE_MIN_ACCOUNTS:
            hits.append("ORDER_SHARED_DEVICE")
            return "available"
    return "truncated"
