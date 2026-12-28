"""Concurrent decisions queue fairly for the SQLite write lock and share durable exports."""
import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import serve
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

    def test_stats_count_waiters_waits_and_timeouts(self):
        self.assertEqual(self.queue.stats("k"), (0, 0, 0, 0, 0, 0))
        held = self.queue.acquire("k", 1)
        with self.assertRaises(TimeoutError):
            self.queue.acquire("k", 0.05)
        thread = self.wait_in_line([], "a", 2)
        time.sleep(0.02)
        waiting, oldest, acquired, timeouts, total, longest = self.queue.stats("k")
        self.assertEqual((waiting, acquired, timeouts), (1, 1, 1))
        self.assertGreaterEqual(oldest, 0.02)
        self.assertGreaterEqual(longest, 0.05)
        held.release()
        thread.join(5)
        waiting, oldest, acquired, timeouts, after, _ = self.queue.stats("k")
        self.assertEqual((waiting, oldest, acquired, timeouts), (0, 0, 2, 1))
        self.assertGreaterEqual(after, total + 0.02)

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
        with self.assertRaises(sqlite3.OperationalError) as nested:
            begin_write(first)
        self.assertNotIsInstance(nested.exception, write_queue.WriteBusy)
        first.close()
        blocker = sqlite3.connect(self.data / "online.sqlite3")
        self.addCleanup(blocker.close)
        blocker.execute("BEGIN IMMEDIATE")
        second.execute("PRAGMA busy_timeout=1")
        with self.assertRaises(write_queue.WriteBusy):
            begin_write(second)
        blocker.rollback()
        begin_write(second)
        second.rollback()


class BusyServiceCase(unittest.TestCase):
    TOKEN = "t" * 20

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)
        patcher = mock.patch.dict(os.environ, {
            "FK_DATA_DIR": tmp.name, "FK_STORAGE_BACKEND": "sqlite", "FK_SERVE_TOKEN": self.TOKEN,
            "FK_SERVE_LOG_PATH": str(self.data / "log.jsonl")})
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in ("FK_AUTH_CONFIG", "FK_RUNTIME_BUNDLE_DIR"):
            os.environ.pop(name, None)
        compute = mock.patch.object(serve, "_compute", lambda event, operator: {"action": "pass"})
        compute.start()
        self.addCleanup(compute.stop)
        self.server = serve.BoundedThreadingHTTPServer(("127.0.0.1", 0), serve.Handler, max_concurrency=4)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(self, path, body=None, token=TOKEN):
        request = urllib.request.Request(
            "http://127.0.0.1:%d%s" % (self.server.server_address[1], path),
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                return response.status, json.loads(response.read()), response.headers
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read()), error.headers

    def use_tenants(self, **permissions):
        rows = {}
        for tenant, granted in permissions.items():
            (self.data / tenant).mkdir()
            rows[hashlib.sha256(tenant.encode()).hexdigest()] = {
                "principal": "p", "tenant": tenant, "app": "app", "data_dir": str(self.data / tenant),
                "source_kind": "business", "permissions": granted, "expires_at": time.time() + 60}
        path = self.data / "auth.json"
        path.write_text(json.dumps(rows))
        os.environ["FK_AUTH_CONFIG"] = str(path)

    def assert_busy_then_retry(self, holder, path="/decide", token=TOKEN):
        event = {"event_id": "e1", "uid": "u", "type": "login", "ts": time.time()}
        begin_write(holder)
        with self.assertLogs("serve", "WARNING"):
            status, body, headers = self.call(path, event, token)
        self.assertEqual((status, body["error"], body["retry_after_seconds"]), (503, "busy", 5))
        self.assertIn("same event_id", body["detail"])
        self.assertEqual(headers["Retry-After"], "5")
        holder.rollback()
        status, body, _ = self.call(path, event, token)
        self.assertEqual((status, body["idempotent_replay"]), (200, False))

    @unittest.skipUnless(write_queue.enabled(), "native extension not installed")
    def test_queue_timeout_is_retryable_and_visible(self):
        holder = online_store.connect()
        self.addCleanup(holder.close)
        with mock.patch.object(write_queue, "WAIT_SECONDS", 0.05):
            self.assert_busy_then_retry(holder)
        self.assertEqual(self.call("/queue", token="wrong")[0], 401)
        status, stats, _ = self.call("/queue")
        self.assertEqual((status, stats["enabled"], stats["waiting"], stats["timeouts"]), (200, True, 0, 1))
        self.assertGreaterEqual(stats["wait_ms_max"], 50)

    @unittest.skipUnless(write_queue.enabled(), "native extension not installed")
    def test_scoped_credentials_see_only_their_own_queue(self):
        self.use_tenants(a=["decisions.write", "queue.read"], b=["queue.read"], c=["decisions.write"])
        with mock.patch.dict(os.environ, {"FK_DATA_DIR": str(self.data / "a")}):
            holder = online_store.connect()
        self.addCleanup(holder.close)
        with mock.patch.object(write_queue, "WAIT_SECONDS", 0.05):
            self.assert_busy_then_retry(holder, token="a")
        self.assertEqual(self.call("/queue", token="a")[1]["timeouts"], 1)
        self.assertEqual(self.call("/queue", token="b")[1]["acquired"], 0)
        self.assertEqual(self.call("/queue", token="c")[0], 403)

    def test_queue_is_reported_as_disabled(self):
        with mock.patch.object(write_queue, "_queue", None):
            self.assertEqual(self.call("/queue")[:2], (200, {"enabled": False}))
        with mock.patch.dict(os.environ, {"FK_STORAGE_BACKEND": "postgres"}):
            self.assertEqual(self.call("/queue")[:2], (200, {"enabled": False}))


if __name__ == "__main__":
    unittest.main()
