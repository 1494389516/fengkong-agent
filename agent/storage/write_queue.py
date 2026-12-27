"""Optional Rust coordination for in-process writers of one SQLite database.

SQLite retries a busy write lock by sleeping, so a waiting thread can be passed
over repeatedly. Queueing threads first makes the order first come, first served.
Other processes still contend through SQLite. Without the extension (see native/),
callers keep the plain SQLite behavior.
"""
import sqlite3

try:
    import fk_concurrency
except ImportError:
    fk_concurrency = None

WAIT_SECONDS = 10.0
_queue = fk_concurrency.FairQueue() if fk_concurrency else None
_exports = fk_concurrency.Coalescer() if fk_concurrency else None


def enabled():
    return _queue is not None


class QueuedConnection(sqlite3.Connection):
    """Holds a queue turn from begin_write() until its transaction ends."""
    queue_key = None
    _turn = None

    def begin_write(self, *, next_turn=False):
        if _queue is not None and self.queue_key and self._turn is None:
            try:
                self._turn = _queue.acquire(self.queue_key, WAIT_SECONDS, next_turn)
            except TimeoutError as exc:
                raise sqlite3.OperationalError("database is locked") from exc
        try:
            self.execute("BEGIN IMMEDIATE")
        finally:
            self._release()

    def _release(self):
        if self._turn is not None and not self.in_transaction:
            self._turn.release()
            self._turn = None

    def commit(self):
        try:
            super().commit()
        finally:
            self._release()

    def rollback(self):
        try:
            super().rollback()
        finally:
            self._release()

    def close(self):
        super().close()
        if self._turn is not None:
            self._turn.release()
            self._turn = None


def share_export(key, work):
    """Run work, or wait for a concurrent caller's run that started after this call."""
    if _exports is None:
        work()
    else:
        _exports.run(key, work, WAIT_SECONDS)
