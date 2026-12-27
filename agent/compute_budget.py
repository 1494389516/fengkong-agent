"""Cooperative, bounded built-in feature execution; never truncate silently.

This bounds feature work, not arbitrary Python, RPCs, all service memory, or
SQLite write-lock waiting. The semaphore is per process, not a fleet quota.
"""
import contextvars
import json
import math
import os
import sqlite3
import threading
import time
from contextlib import contextmanager

from .compute_admission import DEFAULT_CONTRACT, validate_contract

EXTERNAL_BUDGET_ENV = 'FK_ENGINE_EXTERNAL_BUDGET_MS'
DEFAULT_EXTERNAL_BUDGET_MS = 1000.0
MAX_EXTERNAL_BUDGET_MS = 5000.0
REPLAY_LOAD_SECONDS = 60.0

_current = contextvars.ContextVar('feature_compute_budget', default=None)
_slots = threading.BoundedSemaphore(16)
_simulation = contextvars.ContextVar('simulation_compute_contract', default=None)


class ComputeBudgetExceeded(RuntimeError):
    pass


def external_limit_seconds():
    """Cumulative remote-call allowance per decision, held under the write lock."""
    try:
        value = float(os.environ.get(EXTERNAL_BUDGET_ENV) or DEFAULT_EXTERNAL_BUDGET_MS)
    except ValueError:
        value = DEFAULT_EXTERNAL_BUDGET_MS
    if not math.isfinite(value) or value <= 0:
        value = DEFAULT_EXTERNAL_BUDGET_MS
    return min(value, MAX_EXTERNAL_BUDGET_MS) / 1000


class Budget:
    def __init__(self, contract):
        self.contract = validate_contract(contract)
        self.external_limit = external_limit_seconds()
        self.external_seconds = 0.0
        self.deadline = self.now() + contract['deadline_ms'] / 1000
        self.calls = 0

    def now(self):
        """Feature clock: time spent waiting on external services is excluded."""
        return time.monotonic() - self.external_seconds

    @contextmanager
    def external_call(self, timeout):
        """Charge a remote call to its own cumulative allowance, not feature time."""
        remaining = self.external_limit - self.external_seconds
        if remaining <= 0:
            raise TimeoutError('external_call_budget')
        started = time.monotonic()
        try:
            yield min(timeout, remaining)
        finally:
            self.external_seconds += time.monotonic() - started

    def check(self):
        if self.now() >= self.deadline:
            raise ComputeBudgetExceeded('feature_deadline')

    def account(self, rows):
        self.check()
        self.calls += 1
        if self.calls > self.contract['max_feature_calls']:
            raise ComputeBudgetExceeded('feature_call_limit')
        if len(rows) > self.contract['max_account_events']:
            raise ComputeBudgetExceeded('account_event_limit')


def current_budget():
    return _current.get()


@contextmanager
def feature_budget(contract=None):
    if _current.get() is not None:
        active = _current.get()
        prev_contract = dict(active.contract)
        prev_deadline = active.deadline
        try:
            if contract is not None:
                limits = validate_contract(contract)
                for key, value in limits.items():
                    if type(value) is int and key != 'version':
                        active.contract[key] = min(active.contract[key], value)
                active.deadline = min(active.deadline, active.now() + limits['deadline_ms'] / 1000)
            active.check()
            yield active
            active.check()
        finally:
            active.contract = prev_contract
            active.deadline = prev_deadline
        return
    if contract is None:
        from .runtime_bundle import current_bundle
        bundle = current_bundle()
        contract = bundle['feature']['compute_contract'] if bundle else (_simulation.get() or DEFAULT_CONTRACT)
    budget = Budget(contract)
    if not _slots.acquire(blocking=False):
        raise ComputeBudgetExceeded('feature_concurrency_limit')
    token = _current.set(budget)
    try:
        yield budget
        budget.check()
    finally:
        _current.reset(token)
        _slots.release()


@contextmanager
def replay_input(contract=None):
    """Load the shared history of a whole replay under one decision's input limits.

    One decision's deadline does not fit this one-off load; it gets its own.
    """
    nested = current_budget() is not None
    with feature_budget(contract) as budget:
        if not nested:
            budget.deadline = budget.now() + REPLAY_LOAD_SECONDS
        yield budget


def bounded_history(rows, *, encoded=False):
    budget = current_budget()
    if budget is None:
        return [json.loads(r) for r in rows] if encoded else list(rows)
    limits = budget.contract
    result, total = [], 0
    for row in rows:
        budget.check()
        if len(result) >= limits['max_history_events']:
            raise ComputeBudgetExceeded('history_event_limit')
        if encoded and row is None:
            raise ComputeBudgetExceeded('event_byte_limit')
        raw = row if encoded else json.dumps(row, ensure_ascii=False, allow_nan=False)
        # Cheap length test before allocating UTF-8 bytes for an oversized value.
        if len(raw) > limits['max_event_bytes']:
            raise ComputeBudgetExceeded('event_byte_limit')
        size = len(raw.encode('utf-8'))
        total += size
        if size > limits['max_event_bytes'] or total > limits['max_history_bytes']:
            raise ComputeBudgetExceeded('history_byte_limit')
        result.append(json.loads(raw) if encoded else row)
    budget.check()
    return result


@contextmanager
def sql_budget(db):
    budget = current_budget()
    if budget is None:
        yield
        return
    from .storage import postgres
    if postgres(db):
        import psycopg
        # A timed-out statement aborts its transaction. A savepoint permits the
        # caller to durably record the explicit review/fallback decision.
        with db.raw.transaction():
            previous = db.raw.execute('SHOW statement_timeout').fetchone()[0]
            db.raw.execute("SELECT set_config('statement_timeout', %s, true)",
                           (str(max(1, int((budget.deadline-budget.now())*1000))),))
            try:
                with db.raw.transaction():
                    yield
                    budget.check()
            except psycopg.errors.QueryCanceled as exc:
                raise ComputeBudgetExceeded('history_sql_budget') from exc
            finally:
                db.raw.execute("SELECT set_config('statement_timeout', %s, true)", (previous,))
        return
    steps = 0
    def progress():
        nonlocal steps
        steps += 100
        return int(steps >= budget.contract['max_sql_steps'] or budget.now() >= budget.deadline)
    db.set_progress_handler(progress, 100)
    try:
        yield
        budget.check()
    except sqlite3.OperationalError as exc:
        if 'interrupted' in str(exc).lower():
            raise ComputeBudgetExceeded('history_sql_budget') from exc
        raise
    finally:
        db.set_progress_handler(None, 0)


def fallback_result(event, error):
    from .runtime_bundle import annotate_bundle, current_bundle
    bundle = current_bundle()
    return annotate_bundle({
        'ts': time.time(), 'uid': event.get('uid'), 'action': 'review', 'hits': [], 'rules': [],
        'policy_version': bundle.get('versions', {}).get('policy') if bundle else None,
        'source': 'compute_budget_fallback', 'degraded': True,
        'degraded_reason': str(error), 'reason_codes': ['FEATURE_COMPUTE_BUDGET_EXCEEDED'],
        'escalate_to_human': True, 'agent_cannot_override': True,
        'features_snapshot': None,
        'components': {'features': {'status': 'unavailable', 'reason': str(error), 'required': True}},
    })


@contextmanager
def simulation_contract(contract):
    token = _simulation.set(validate_contract(contract))
    try:
        yield
    finally:
        _simulation.reset(token)


def simulation_key():
    from .compute_admission import digest
    return digest(_simulation.get() or DEFAULT_CONTRACT)


def sql_body_expression(db=None):
    budget = current_budget()
    if budget is None:
        return 'body'
    # Avoid transferring an oversized SQLite value into Python before checking it.
    from .storage import postgres
    size = 'octet_length(body)' if postgres(db) else 'length(CAST(body AS BLOB))'
    return 'CASE WHEN '+size+' <= %d THEN body ELSE NULL END' % budget.contract['max_event_bytes']
