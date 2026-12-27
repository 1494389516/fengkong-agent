"""Concurrent decisions queue fairly for the SQLite write lock and share durable exports."""
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from agent.storage import begin_write, write_queue
from agent.tools import online_store


def wait_until(condition):
    deadline = time.monotonic() + 5
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError("condition not reached")
        time.sleep(0.001)


@unittest.skipUnless(write_queue.enabled(), "native extension not installed")
class QueueCase(unittest.TestCase):
    def setUp(self):
        self.queue = write_queue.fk_concurrency.FairQueue()

    def wait_in_line(self, order, name, depth, **kwargs):
        def work():
            turn = self.queue.acquire("k", 5, **kwargs)
            order.append(name)
            turn.release()
        thread = threading.Thread(target=work)
        thread.start()
        self.addCleanup(thread.join)
        wait_until(lambda: self.queue.depth("k") == depth)
        return thread

    def test_arrival_order_with_export_going_next(self):
        held = self.queue.acquire("k", 1)
        order = []
        threads = [self.wait_in_line(order, name, name + 2) for name in range(5)]
        threads.append(self.wait_in_line(order, "export", 7, next=True))
        held.release()
        for thread in threads:
            thread.join(5)
        self.assertEqual(order, ["export", 0, 1, 2, 3, 4])

    def test_timeout_leaves_the_queue_usable(self):
        held = self.queue.acquire("k", 1)
        with self.assertRaises(TimeoutError):
            self.queue.acquire("k", 0.01)
        self.queue.acquire("other", 0).release()
        held.release()
        held.release()
        self.queue.acquire("k", 0).release()
        self.assertEqual(self.queue.depth("k"), 0)

    def test_dropped_turn_is_released(self):
        turn = self.queue.acquire("k", 1)
        del turn
        self.queue.acquire("k", 0).release()


@unittest.skipUnless(write_queue.enabled(), "native extension not installed")
class SharedExportCase(unittest.TestCase):
    def start_two_waiters(self, first_fails):
        """One run in progress, then two callers whose data it may have missed."""
        runs = write_queue.fk_concurrency.Coalescer()
        entered, proceed = threading.Event(), threading.Event()
        calls = []

        def first():
            entered.set()
            proceed.wait(5)
            if first_fails:
                raise OSError("disk full")

        with ThreadPoolExecutor(3) as pool:
            leader = pool.submit(runs.run, "k", first, 5)
            self.assertTrue(entered.wait(5))
            waiters = [pool.submit(runs.run, "k", lambda: calls.append(1), 5) for _ in range(2)]
            time.sleep(0.1)
            self.assertEqual(calls, [])
            proceed.set()
            return leader, sorted(w.result(5) for w in waiters), calls

    def test_waiters_share_one_later_run(self):
        leader, ran, calls = self.start_two_waiters(False)
        self.assertTrue(leader.result())
        self.assertEqual((ran, calls), ([False, True], [1]))

    def test_failure_reaches_only_its_caller(self):
        leader, ran, calls = self.start_two_waiters(True)
        with self.assertRaises(OSError):
            leader.result()
        self.assertEqual((ran, calls), ([False, True], [1]))


class ConcurrentDecisionCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)
        patcher = mock.patch.dict(os.environ, {"FK_DATA_DIR": tmp.name, "FK_STORAGE_BACKEND": "sqlite"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def decide_and_export(self, number):
        event = {"event_id": "e%d" % (number // 2), "uid": "u", "type": "login", "ts": 1000.0}
        record, replay = online_store.decide(
            event, "test", lambda e, o: {"action": "pass"}, scope=("t", "a"),
            source_kind="business", received_at=1000.0)
        log = self.data / "log.jsonl"
        online_store.export_outbox(log)
        exported = {json.loads(line)["decision_id"] for line in log.read_text().splitlines()}
        return record["decision_id"], replay, record["decision_id"] in exported

    def check(self):
        with ThreadPoolExecutor(16) as pool:
            results = list(pool.map(self.decide_and_export, range(80)))
        self.assertTrue(all(exported for _, _, exported in results))
        self.assertEqual(sum(replay for _, replay, _ in results), 40)
        lines = (self.data / "log.jsonl").read_text().splitlines()
        self.assertEqual(len(lines), 40)
        self.assertEqual({json.loads(line)["decision_id"] for line in lines},
                         {decision_id for decision_id, _, _ in results})

    def test_every_response_is_exported_once(self):
        self.check()

    def test_same_results_without_the_extension(self):
        with mock.patch.multiple(write_queue, _queue=None, _exports=None):
            self.check()

    def test_turn_is_released_when_begin_fails_or_connection_closes(self):
        first, second = online_store.connect(), online_store.connect()
        self.addCleanup(second.close)
        begin_write(first)
        with self.assertRaises(sqlite3.OperationalError):
            begin_write(first)
        first.close()
        blocker = sqlite3.connect(self.data / "online.sqlite3")
        self.addCleanup(blocker.close)
        blocker.execute("BEGIN IMMEDIATE")
        second.execute("PRAGMA busy_timeout=1")
        with self.assertRaises(sqlite3.OperationalError):
            begin_write(second)
        blocker.rollback()
        begin_write(second)
        second.rollback()


if __name__ == "__main__":
    unittest.main()
