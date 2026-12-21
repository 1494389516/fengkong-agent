"""Regression tests for serve.py routing, validation, idempotency, and LLM isolation."""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import serve


class ServeValidationAndRoutingTests(unittest.TestCase):
    def setUp(self):
        self.now = time.time()

    def _valid_event(self, **overrides):
        event = {
            "event_id": "evt-001",
            "uid": "u_1001",
            "type": "login",
            "ts": self.now,
            "ip": "203.0.113.10",
            "device_id": "dev-1",
        }
        event.update(overrides)
        return event

    def test_validate_event_accepts_valid_login(self):
        self.assertEqual(serve._validate_event(self._valid_event(), now=self.now), "")

    def test_validate_event_rejects_reserved_server_fields(self):
        for field in ("tenant_id", "app_id", "source_kind", "received_at", "decision_id", "_source_ts"):
            err = serve._validate_event(self._valid_event(**{field: "spoofed"}), now=self.now)
            self.assertTrue(err, msg=f"expected rejection for {field}")

    def test_validate_event_rejects_non_business_kind(self):
        err = serve._validate_event(self._valid_event(kind="sdk_report"), now=self.now)
        self.assertTrue(err)

    def test_validate_event_rejects_future_and_stale_timestamps(self):
        self.assertTrue(serve._validate_event(self._valid_event(ts=self.now + 120), now=self.now))
        self.assertTrue(serve._validate_event(self._valid_event(ts=self.now - 900), now=self.now))

    def test_validate_event_requires_amount_for_order(self):
        self.assertTrue(serve._validate_event(self._valid_event(type="order"), now=self.now))
        self.assertEqual(
            serve._validate_event(self._valid_event(type="order", amount=19.9), now=self.now),
            "",
        )

    def test_http_query_string_routing_auth_and_idempotency(self):
        token = "test-serve-token-123456"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            data_dir = tmp_path / "data"
            data_dir.mkdir()
            (data_dir / "events_sample.json").write_text("[]", encoding="utf-8")
            (data_dir / "blacklist.json").write_text("[]", encoding="utf-8")
            (data_dir / "thresholds.json").write_text("{}", encoding="utf-8")
            (data_dir / "labels.json").write_text("{}", encoding="utf-8")
            log_path = tmp_path / "serve_decisions.jsonl"
            env = {
                "FK_DATA_DIR": str(data_dir),
                "FK_SERVE_TOKEN": token,
                "FK_SERVE_LOG_PATH": str(log_path),
            }
            with mock.patch.dict(os.environ, env, clear=False):
                # Clear FK_AUTH_CONFIG if present in ambient env
                os.environ.pop("FK_AUTH_CONFIG", None)
                srv = serve.BoundedThreadingHTTPServer(("127.0.0.1", 0), serve.Handler, max_concurrency=4)
                port = srv.server_address[1]
                thread = threading.Thread(target=srv.serve_forever, daemon=True)
                thread.start()
                try:
                    # Query string on GET /health must route properly
                    with mock.patch("agent.tools.ensure_loaded", side_effect=AssertionError("offline registry loaded")), \
                            urllib.request.urlopen(f"http://127.0.0.1:{port}/health?check=1", timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        body = json.loads(resp.read().decode("utf-8"))
                        self.assertTrue(body.get("ok"))
                        self.assertEqual(body["readiness"], "not_checked")

                    # Missing auth on POST /decide returns 401
                    payload = json.dumps(self._valid_event(event_id="evt-qs-1", ts=time.time())).encode("utf-8")
                    req_unauth = urllib.request.Request(
                        f"http://127.0.0.1:{port}/decide?trace=1",
                        data=payload,
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(req_unauth, timeout=5)
                    self.assertEqual(ctx.exception.code, 401)

                    # Authorized POST /decide?trace=1 routes, decides without openai, and replays idempotently
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/decide?trace=1",
                        data=payload,
                        headers={
                            "Content-Type": "application/json",
                            "Authorization": f"Bearer {token}",
                        },
                        method="POST",
                    )
                    had_openai = "openai" in sys.modules
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        first = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(first["idempotent_replay"])
                    self.assertTrue(first["agent_cannot_override"])
                    if not had_openai:
                        self.assertNotIn("openai", sys.modules)

                    with urllib.request.urlopen(req, timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        second = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(second["idempotent_replay"])
                    self.assertEqual(first["decision_id"], second["decision_id"])
                    self.assertEqual(first["action"], second["action"])
                finally:
                    srv.shutdown()
                    srv.server_close()


if __name__ == "__main__":
    unittest.main()
