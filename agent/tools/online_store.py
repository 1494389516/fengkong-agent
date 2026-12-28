"""Transactional decision/event/outbox authority; JSONL is a derived export.

PostgreSQL and the local SQLite adapter preserve the same atomic business
boundary. Read/check/write decision transactions serialize within a namespace.
"""
from ..storage import (postgres, begin_write, order_column, json_text,
                       namespace)
from ..storage.write_queue import QueuedConnection, share_export, stats as _queue_stats
import hashlib
import json
import os
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass

from .datasource import data_dir, account_evidence_reader
from .idemp_store import IdempotencyConflict

RECONCILE_WINDOW = 1000
_INIT_LOCK = threading.Lock()
_INITIALIZED_DBS: set = set()
_PROJECTION_LOCK = threading.Lock()
# path_str -> (stat_sig, set_of_decision_ids)
_PROJECTION_CACHE: dict = {}


@dataclass(frozen=True)
class PreparedDecision:
    event: dict
    device_graph_shadow: dict


def _stat_sig(path):
    st = path.stat()
    return (st.st_ino, st.st_size, st.st_mtime_ns)


def connect(*, _migration=False):
    if postgres():
        from ..storage import connect as storage_connect
        return storage_connect("online")
    legacy = data_dir() / "decide_idemp.json"
    if legacy.exists() and not _migration:
        from .idemp_store import _load
        if _load():
            raise RuntimeError("legacy idempotency migration required before online activation")
    path = data_dir() / "online.sqlite3"
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10, factory=QueuedConnection)
    resolved = db.queue_key = str(path.resolve())
    inode = path.stat().st_ino if path.exists() else None
    cache_key = (resolved, inode) if inode is not None else None
    need_init = True
    if cache_key is not None:
        with _INIT_LOCK:
            need_init = cache_key not in _INITIALIZED_DBS
    if need_init:
        # WAL is persistent; initialize once per DB path/inode under the cross-process lock.
        from .datasource import file_lock
        with file_lock(path):
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript('''
                CREATE TABLE IF NOT EXISTS decisions (
                    tenant TEXT, app TEXT, event_id TEXT, fingerprint TEXT NOT NULL,
                    decision_id TEXT UNIQUE NOT NULL, record TEXT NOT NULL,
                    PRIMARY KEY(tenant, app, event_id));
                CREATE TABLE IF NOT EXISTS events (
                    tenant TEXT, app TEXT, event_id TEXT, occurred_at REAL,
                    recorded_at REAL, body TEXT NOT NULL,
                    PRIMARY KEY(tenant, app, event_id));
                CREATE INDEX IF NOT EXISTS events_scope_order ON events(tenant, app, occurred_at, event_id);
                CREATE INDEX IF NOT EXISTS events_account_order
                  ON events(tenant, app, json_extract(body, '$.uid'), occurred_at, event_id);
                CREATE INDEX IF NOT EXISTS events_device_account
                  ON events(tenant, app, substr(json_extract(body, '$.device_id'),1,257),
                            json_extract(body, '$.uid'), occurred_at);
                CREATE TABLE IF NOT EXISTS outbox (
                    decision_id TEXT PRIMARY KEY, body TEXT NOT NULL, exported INTEGER DEFAULT 0);
                CREATE INDEX IF NOT EXISTS outbox_pending ON outbox(exported) WHERE exported=0;
            ''')
        new_inode = path.stat().st_ino if path.exists() else None
        if new_inode is not None:
            with _INIT_LOCK:
                _INITIALIZED_DBS.add((resolved, new_inode))
    db.execute("PRAGMA synchronous=FULL")
    return db


def write_queue_stats():
    """Write queue state of the current dataset; PostgreSQL does not use the queue."""
    if postgres():
        return {"enabled": False}
    return _queue_stats(str((data_dir() / "online.sqlite3").resolve()))


def _fault(stage):
    """Fault-injection seam; no production behavior."""


def account_history(db, tenant, app, uid, as_of, window, received_at):
    """Point-in-time account events, as visible to a decision received at received_at."""
    from ..compute_budget import bounded_history, sql_body_expression
    clauses = ["tenant=?", "app=?", json_text(db, "body", "uid")+"=?",
               "occurred_at<?", "recorded_at<=?"]
    params = [tenant, app, uid, as_of, min(as_of, received_at)]
    if window:
        clauses.append("occurred_at>=?")
        params.append(as_of - window)
    return bounded_history((r[0] for r in db.execute(
        "SELECT " + sql_body_expression(db) +
        (" FROM events WHERE " if postgres(db) else " FROM events INDEXED BY events_account_order WHERE ") +
        " AND ".join(clauses) + " ORDER BY occurred_at,event_id", params)), encoded=True)


def recent_decisions(limit=RECONCILE_WINDOW):
    """Most recent committed decisions of the current tenant/app, oldest first."""
    from ..storage import online_available, online_reader
    from ..tenancy import current_context
    if not online_available():
        return []
    db = online_reader()
    try:
        where, params = "", []
        ctx = current_context()
        if ctx:
            where = " WHERE %s=? AND %s=?" % (json_text(db, "body", "tenant_id"),
                                              json_text(db, "body", "app_id"))
            params = [ctx.tenant, ctx.app]
        rows = db.execute("SELECT body FROM outbox" + where + " ORDER BY " + order_column(db) +
                          " DESC LIMIT ?", [*params, limit]).fetchall()
    finally:
        db.close()
    records = [json.loads(row[0]) for row in reversed(rows)]
    return [{**r, "uid": r["event"].get("uid"), "ts": r["event"].get("ts"),
             "_online": True} for r in records]


def decide(event, operator, compute, *, scope, source_kind, received_at, prepare=None):
    tenant, app = scope
    if not all(isinstance(v, str) and v.strip() for v in scope):
        raise ValueError("authenticated tenant/app required")
    if source_kind not in ("business", "legacy_client"):
        raise ValueError("SDK reports are not business events")
    serialized = json.dumps(event, sort_keys=True, ensure_ascii=False, allow_nan=False)
    fingerprint = hashlib.sha256((source_kind + serialized).encode()).hexdigest()
    key = (tenant, app, event["event_id"])
    from .datasource import warm_rule_tables
    warm_rule_tables()
    db = connect()
    try:
        begin_write(db)
        row = db.execute("SELECT fingerprint, record FROM decisions WHERE tenant=? AND app=? AND event_id=?", key).fetchone()
        if row:
            if row[0] != fingerprint:
                raise IdempotencyConflict("event_id 已用于不同请求体")
            db.rollback()
            return json.loads(row[1]), True
        received_at = time.time() if received_at is None else received_at
        prepared = prepare(dict(event), db) if prepare is not None else event
        # Keep audit-only signals out of rules, remote requests and future account history.
        evaluation = dict(prepared.event if isinstance(prepared, PreparedDecision) else prepared)
        evaluation.update(tenant_id=tenant, app_id=app, received_at=received_at, recorded_at=received_at,
                          occurred_at=event["ts"], source_kind=source_kind)
        if source_kind == "legacy_client":
            evaluation["_source_ts"] = event["ts"]
            evaluation["ts"] = received_at
        from ..runtime_bundle import request_bundle
        from ..compute_budget import (feature_budget, sql_budget,
                                      ComputeBudgetExceeded, fallback_result)
        snapshot_id = None  # Missing evidence must not look like an empty snapshot.
        order_shadow = None
        with request_bundle():
            from ..runtime_bundle import current_bundle
            from ..engine import _active_strategy
            contract = None if current_bundle() else _active_strategy().get('compute_contract')
            try:
                with feature_budget(contract), sql_budget(db):
                    evidence = []
                    def read_account(uid, as_of, window):
                        # The built-in executor has account-only dependencies. Reject
                        # a broader request rather than expose an incomplete snapshot.
                        if uid != evaluation.get('uid') or as_of != evaluation['ts']:
                            raise ComputeBudgetExceeded('unplanned_online_history_read')
                        rows = account_history(db, tenant, app, uid, as_of, window, received_at)
                        evidence.append({'uid': uid, 'as_of': as_of, 'window': window, 'rows': rows})
                        return rows
                    with account_evidence_reader(read_account):
                        record = dict(compute(evaluation, operator))
                    if record.get('source') != 'compute_budget_fallback':
                        snapshot_id = hashlib.sha256(json.dumps(evidence, sort_keys=True).encode()).hexdigest()
            except ComputeBudgetExceeded as exc:
                snapshot_id = None
                record = fallback_result(evaluation, exc)
            if evaluation.get("type") == "order":
                from ..order_shadow import evaluate as evaluate_order_shadow
                order_shadow = evaluate_order_shadow(db, tenant, app, evaluation)
        record.update(decision_id=str(uuid.uuid4()), tenant_id=tenant, app_id=app,
                      business_event_id=event["event_id"], feature_snapshot_id=snapshot_id,
                      event=evaluation, approver=operator, evaluated_at=time.time())
        if isinstance(prepared, PreparedDecision):
            record["device_graph_shadow"] = prepared.device_graph_shadow
        if order_shadow is not None:
            record["order_shadow"] = order_shadow
        blob = json.dumps(record, ensure_ascii=False, allow_nan=False)
        db.execute("INSERT INTO decisions VALUES (?,?,?,?,?,?)", (*key, fingerprint, record["decision_id"], blob))
        _fault("after_decision")
        db.execute("INSERT INTO events VALUES (?,?,?,?,?,?)", (*key, evaluation["ts"], received_at,
                   json.dumps(evaluation, ensure_ascii=False, allow_nan=False)))
        _fault("after_event")
        db.execute("INSERT INTO outbox(decision_id,body) VALUES (?,?)", (record["decision_id"], blob))
        _fault("before_commit")
        db.commit()
        _fault("after_commit")
        return record, False
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()


def _append_projection_batch(path, items):
    """Append new JSONL items incrementally under file_lock (O(1) steady-state).

    Validates the existing projection whenever the file stat signature changed
    (or on first touch in this process), preserving damaged-projection detection
    and idempotent deduplication without O(N^2) full-file rewrites.
    """
    from .datasource import file_lock
    path.parent.mkdir(parents=True, exist_ok=True)
    resolved = str(path.resolve())
    with file_lock(path):
        existing = None
        if path.exists():
            sig = _stat_sig(path)
            with _PROJECTION_LOCK:
                cached = _PROJECTION_CACHE.get(resolved)
                if cached is not None and cached[0] == sig:
                    existing = cached[1]
            if existing is None:
                lines = path.read_text(encoding="utf-8").splitlines()
                # A damaged projection is an error, never silently reset.
                existing = {json.loads(line).get("decision_id") for line in lines if line.strip()}
        else:
            existing = set()

        to_write = []
        added_ids = []
        for decision_id, item in items:
            if decision_id not in existing:
                to_write.append(json.dumps(item, ensure_ascii=False) + "\n")
                existing.add(decision_id)
                added_ids.append(decision_id)

        if to_write:
            with path.open("a", encoding="utf-8") as fh:
                fh.writelines(to_write)
                fh.flush()
                os.fsync(fh.fileno())

        if path.exists():
            new_sig = _stat_sig(path)
            with _PROJECTION_LOCK:
                _PROJECTION_CACHE[resolved] = (new_sig, existing)


def export_outbox(log_path):
    """Idempotent local JSONL projection, retried after failures and replays.

    Returns after every decision committed before the call is durably exported;
    concurrent callers may share one export.
    """
    key = json.dumps([str(log_path), str(data_dir()), namespace() if postgres() else None])
    share_export(key, lambda: _export_pending(log_path))


def _export_pending(log_path):
    db = connect()
    try:
        rows = db.execute("SELECT decision_id,body FROM outbox WHERE exported=0 ORDER BY " +
                          order_column(db)).fetchall()
        if not rows:
            return
        log_items = []
        lineage_items = []
        exported_ids = []
        for decision_id, body in rows:
            record = json.loads(body)
            lineage = {**record, "decision": record.get("action"),
                       "uid": record["event"].get("uid"), "event_id": record["business_event_id"]}
            log_items.append((decision_id, record))
            lineage_items.append((decision_id, lineage))
            exported_ids.append((decision_id,))
        _append_projection_batch(log_path, log_items)
        _append_projection_batch(data_dir() / "decision_lineage.jsonl", lineage_items)
        # Exports are merged, so at most one per process skips ahead of waiting decisions.
        begin_write(db, serialized=False, next_turn=True)
        db.executemany("UPDATE outbox SET exported=1 WHERE decision_id=?", exported_ids)
        db.commit()
    finally:
        db.close()


def migrate_legacy(tenant, app, mapping_path):
    """Offline migration: stop legacy writers; explicitly map hashed keys to source events.

    No missing events or fingerprints are invented. Existing completed public
    decisions are retained; conflicting or in-flight records abort the migration.
    """
    from pathlib import Path
    from .datasource import file_lock
    from .idemp_store import event_key
    if not all(isinstance(v,str) and v.strip() for v in (tenant,app)):
        raise ValueError("tenant/app required")
    legacy = data_dir() / "decide_idemp.json"
    mapping = json.loads(Path(mapping_path).read_text())
    with file_lock(legacy):
        records = json.loads(legacy.read_text())
        if not isinstance(records,dict) or set(records) != set(mapping):
            raise ValueError("mapping must account for every legacy record")
        db = connect(_migration=True)
        try:
            begin_write(db)
            for key, old in records.items():
                item = mapping[key]; event=item["event"]; source=item["source_kind"]
                if old.get("status") != "done" or not isinstance(old.get("public"),dict):
                    raise ValueError("in-flight or malformed legacy record")
                if event_key(event["event_id"]) != key or source not in ("business","legacy_client"):
                    raise ValueError("legacy event mapping mismatch")
                completed=old.get("completed_at")
                if type(completed) not in (int,float) or not __import__('math').isfinite(completed):
                    raise ValueError("legacy knowledge time unavailable")
                serialized=json.dumps(event,sort_keys=True,ensure_ascii=False,allow_nan=False)
                fp=hashlib.sha256((source+serialized).encode()).hexdigest()
                identity=(tenant,app,event["event_id"])
                prior=db.execute("SELECT fingerprint,record FROM decisions WHERE tenant=? AND app=? AND event_id=?",identity).fetchone()
                if prior:
                    existing=json.loads(prior[1])
                    if (prior[0]!=fp or existing.get("migration",{}).get("legacy_key")!=key
                            or any(existing.get(k)!=v for k,v in old["public"].items())):
                        raise IdempotencyConflict("migration conflicts with existing event")
                    continue
                evaluation={**event,"tenant_id":tenant,"app_id":app,"received_at":completed,
                            "recorded_at":completed,"occurred_at":event["ts"],"source_kind":source}
                if source=="legacy_client":evaluation.update(_source_ts=event["ts"],ts=completed)
                record={**old["public"],"decision_id":str(uuid.uuid4()),"tenant_id":tenant,"app_id":app,
                        "business_event_id":event["event_id"],"event":evaluation,"evaluated_at":completed,
                        "migration":{"source":"decide_idemp.json","legacy_key":key,
                                     "legacy_input_fingerprint":old.get("input_fingerprint")}}
                blob=json.dumps(record,ensure_ascii=False,allow_nan=False)
                db.execute("INSERT INTO decisions VALUES (?,?,?,?,?,?)",(*identity,fp,record["decision_id"],blob))
                db.execute("INSERT INTO events VALUES (?,?,?,?,?,?)",(*identity,evaluation["ts"],completed,json.dumps(evaluation,allow_nan=False)))
                db.execute("INSERT INTO outbox(decision_id,body) VALUES (?,?)",(record["decision_id"],blob))
            db.commit()
            # A crash before rename is safe: rerunning compares all fingerprints.
            archive=legacy.with_name("decide_idemp.migrated."+hashlib.sha256(legacy.read_bytes()).hexdigest()+".json")
            legacy.replace(archive)
            return {"migrated":len(records),"archive":str(archive)}
        except BaseException:
            db.rollback();raise
        finally:db.close()


def main():
    import argparse
    p=argparse.ArgumentParser(description="Offline legacy idempotency migration; stop old writers first")
    p.add_argument("command",choices=["migrate-legacy"])
    p.add_argument("--tenant",required=True);p.add_argument("--app",required=True)
    p.add_argument("--mapping",required=True)
    args=p.parse_args()
    print(json.dumps(migrate_legacy(args.tenant,args.app,args.mapping)))

if __name__=="__main__":main()
