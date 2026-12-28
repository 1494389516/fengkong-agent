"""Bounded retries for model calls and graph events."""
import contextlib
import io
import json
import os
import threading
import time
import unittest
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest import mock

from agent import graph_risk, graph_worker, graph_worker_health, llm
from agent.event_bus import event_bus
from tests.test_decision_path_reliability import DecisionPathCase

TOPIC = graph_worker_health.TOPIC
COMPLETION = {"id": "a", "object": "chat.completion", "created": 1, "model": "m", "choices": [
    {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "ok"}}]}


class ModelCallTests(unittest.TestCase):
    def setUp(self):
        self.replies, self.requests, self.notices = [], 0, []
        self.disconnected = threading.Event()
        case = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                case.requests += 1
                status, headers = case.replies.pop(0)
                self.send_response(status if isinstance(status, int) else 200)
                self.send_header("Content-Type", "application/json")
                for item in headers.items():
                    self.send_header(*item)
                if status == "cut":
                    self.send_header("Content-Length", "999")
                self.end_headers()
                if status == "stall" or "X-Stall" in headers:
                    time.sleep(1)
                with contextlib.suppress(OSError):
                    if status == "keepalive":
                        for _ in range(40):
                            try:
                                self.wfile.write(b"\n")
                            except OSError:
                                case.disconnected.set()
                                raise
                            time.sleep(0.05)
                    self.wfile.write(json.dumps(COMPLETION).encode())

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.cfg = {"api_key": "k", "base_url": "http://127.0.0.1:%d" % server.server_port}

    def call(self, *replies, max_wait=30, **cfg):
        self.replies[:] = [r if isinstance(r, tuple) else (r, {}) for r in replies]
        self.requests = 0
        return llm.call_model(llm.make_client({**self.cfg, **cfg}), {"model": "m", "messages": []},
                              max_wait=max_wait, on_notice=self.notices.append)

    def test_transient_errors_retry_and_say_so(self):
        response = self.call(500, 429, 200)
        self.assertEqual(response.choices[0].message.content, "ok")
        self.assertEqual(self.requests, 3)
        self.assertIn("HTTP 500", self.notices[0])
        self.assertIn("限流", self.notices[1])
        self.assertIn("第 2/3 次", self.notices[1])

    def test_permanent_errors_do_not_retry_and_are_explained(self):
        for status, words in ((401, "API key"), (402, "余额不足"), (404, "model")):
            with self.subTest(status=status), self.assertRaises(Exception) as caught:
                self.call(status, 200)
            self.assertEqual(self.requests, 1)
            self.assertIn(words, llm.explain_model_error(caught.exception))
        self.assertEqual(self.notices, [])
        self.assertIsNone(llm.explain_model_error(ValueError("x")))

    def test_client_without_retries_sends_one_request(self):
        with self.assertRaises(Exception):
            self.call(500, 200, max_retries=0)
        self.assertEqual(self.requests, 1)

    def test_server_wait_longer_than_the_budget_is_not_slept(self):
        for value in ("60", formatdate(time.time() + 60, usegmt=True)):
            started = time.monotonic()
            with self.subTest(value=value), self.assertRaises(Exception) as caught:
                self.call((429, {"Retry-After": value}), 200, max_wait=5)
            self.assertLess(time.monotonic() - started, 3)
            self.assertEqual(self.requests, 1)
            self.assertIn("限流", llm.explain_model_error(caught.exception))

    def test_server_wait_given_as_a_date_is_honoured(self):
        started = time.monotonic()
        self.call((429, {"Retry-After": formatdate(time.time() + 3, usegmt=True)}), 200)
        self.assertGreater(time.monotonic() - started, 1.5)
        self.call((429, {"Retry-After": "soon"}), 200)

    def test_retry_date_without_a_zone_is_utc(self):
        self.addCleanup(time.tzset)
        with mock.patch.dict(os.environ, {"TZ": "Asia/Shanghai"}):
            time.tzset()
            error = SimpleNamespace(response=SimpleNamespace(
                headers={"retry-after": time.asctime(time.gmtime(time.time() + 60))}))
            self.assertAlmostEqual(llm._retry_after(error), 60, delta=2)

    def test_keepalive_bytes_cannot_extend_the_total_wait(self):
        started = time.monotonic()
        with self.assertRaises(llm.ModelWaitExceeded) as caught:
            self.call("keepalive", max_wait=0.4)
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertIn("超时", llm.explain_model_error(caught.exception))
        time.sleep(0.3)
        self.assertTrue(self.disconnected.is_set())
        self.assertFalse([t for t in threading.enumerate() if t.name == "model-call"])

    def test_connection_lost_or_stalled_mid_body_is_retried(self):
        for broken, words in (("cut", "连不上"), ("stall", "超时"),
                              ((503, {"Content-Length": "999"}), "连不上"), ((503, {"X-Stall": "1"}), "超时")):
            with self.subTest(broken=broken):
                self.notices.clear()
                self.assertEqual(self.call(broken, 200, timeout=0.5).choices[0].message.content, "ok")
                self.assertIn(words, self.notices[0])

    def test_total_wait_allows_one_full_request(self):
        self.assertEqual(llm.max_total_wait({}), 120)
        self.assertEqual(llm.max_total_wait({"timeout": 600}), 600)


class GraphEventRetryTests(DecisionPathCase):
    def drain(self, at, error=OSError("down")):
        with mock.patch("time.time", return_value=at), \
                mock.patch.object(graph_risk, "ingest_observation", side_effect=error), \
                mock.patch.object(graph_risk, "refresh_dirty_devices", return_value={"refreshed": 0, "failed": []}):
            return graph_risk.consume_pending()

    def test_failures_back_off_then_dead_letter_then_requeue(self):
        event_bus().publish(TOPIC, "dev", {"n": 1})
        now = time.time() + 1
        for attempt, delay in enumerate((15, 60, 240, 960), 1):
            self.assertEqual(self.drain(now)["failed"][0]["attempts"], attempt)
            self.assertEqual(self.drain(now + delay - 1)["failed"], [])
            stats = event_bus().stats(topic=TOPIC, now=now)
            self.assertEqual((stats["pending"], stats["ready"], stats["leased"], stats["retrying"]), (1, 0, 0, 1))
            now += delay + 1
        self.assertEqual(self.drain(now)["failed"][0]["attempts"], 5)
        self.assertEqual(event_bus().stats(topic=TOPIC)["dead_letters"], 1)

        with mock.patch("sys.argv", ["graph_worker", "--requeue-dead"]), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            graph_worker.main()
        self.assertEqual(json.loads(out.getvalue()), {"requeued": 1, "dead_letters": 0})
        self.assertEqual(self.drain(now, error=None)["processed"], 1)
        self.assertEqual(event_bus().stats(topic=TOPIC)["pending"], 0)

    def test_heartbeat_accepts_events_waiting_to_retry(self):
        event_bus().publish(TOPIC, "dev", {"n": 1})
        now = time.time() + 1
        result = self.drain(now)
        graph_worker_health.write_heartbeat(result, event_bus().stats(topic=TOPIC, now=now), now=now)
        health = graph_worker_health.read_health(now=now)
        self.assertEqual(health["reason"], "worker_failures")
        self.assertEqual(health["bus"]["retrying"], 1)

    def test_consumer_group_backs_off_and_requeues(self):
        event_bus().publish(TOPIC, "dev", {"n": 1})
        bus = event_bus("audit")
        event, = bus.claim(TOPIC)
        bus.fail(event.event_id, event.lease_token, "down", retry_delay=60)
        self.assertEqual(bus.claim(TOPIC), [])
        self.assertEqual(bus.stats(topic=TOPIC)["retrying"], 1)
        event, = bus.claim(TOPIC, now=time.time() + 61)
        bus.fail(event.event_id, event.lease_token, "down", max_attempts=2, retry_delay=60)
        self.assertEqual(bus.requeue_dead_letters(TOPIC), [event.event_id])
        self.assertEqual(bus.claim(TOPIC)[0].attempts, 1)


if __name__ == "__main__":
    unittest.main()
