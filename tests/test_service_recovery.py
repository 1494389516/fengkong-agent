"""Readiness probe, graceful stop and workers surviving a storage outage."""
import hashlib
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import serve
from agent import case_worker, service_ready


class ServiceRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = {"FK_DATA_DIR": str(self.root), "FK_SERVE_TOKEN": "t" * 20,
               "FK_SERVE_LOG_PATH": str(self.root / "log.jsonl")}
        patch = mock.patch.dict(os.environ, env)
        patch.start()
        self.addCleanup(patch.stop)
        for name in ("FK_AUTH_CONFIG", "FK_RUNTIME_BUNDLE_DIR"):
            os.environ.pop(name, None)
        service_ready._cached = None
        self.addCleanup(setattr, service_ready, "_cached", None)
        self.server = serve.BoundedThreadingHTTPServer(("127.0.0.1", 0), serve.Handler, max_concurrency=4)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def get(self, path, token="t" * 20):
        request = urllib.request.Request("http://127.0.0.1:%d%s" % (self.server.server_address[1], path),
                                         headers={"Authorization": "Bearer " + token})
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def auth(self, expires_in):
        (self.root / "a").mkdir(exist_ok=True)
        path = self.root / "auth.json"
        path.write_text(json.dumps({hashlib.sha256(b"token").hexdigest(): {
            "principal": "p", "tenant": "a", "app": "app", "data_dir": str(self.root / "a"),
            "source_kind": "business", "permissions": ["cases.read"], "expires_at": time.time() + expires_in}}))
        os.environ["FK_AUTH_CONFIG"] = str(path)

    def test_ready(self):
        self.assertEqual(self.get("/ready"), (200, {"ready": True, "checks": {
            "credentials": "ok", "database": "ok", "runtime_bundle": "ok"}}))

    def test_database_failure_is_reported_without_details_and_recovers(self):
        with mock.patch("agent.tools.online_store.connect", side_effect=RuntimeError("secret-host")), \
                self.assertLogs("agent.service_ready", "ERROR"):
            status, body = self.get("/ready")
        self.assertEqual((status, body["checks"]["database"]), (503, "failed"))
        self.assertNotIn("secret-host", json.dumps(body))
        self.assertEqual(self.get("/health")[0], 200)
        with mock.patch.object(service_ready, "_cached", None):
            self.assertEqual(self.get("/ready")[0], 200)

    def test_each_tenant_is_checked_and_expired_credentials_are_not_ready(self):
        self.auth(60)
        self.assertEqual(self.get("/ready")[0], 200)
        self.assertTrue((self.root / "a" / "online.sqlite3").exists())
        self.auth(-1)
        service_ready._cached = None
        self.assertEqual(self.get("/ready"), (503, {"ready": False, "checks": {"credentials": "expired"}}))

    def test_broken_bundle_is_not_ready_but_last_known_good_is(self):
        with mock.patch("agent.runtime_bundle._load", side_effect=RuntimeError("bad")), \
                self.assertLogs("agent.service_ready", "ERROR"):
            self.assertEqual(self.get("/ready")[0], 503)
        service_ready._cached = None
        with mock.patch("agent.runtime_bundle._load", return_value=({}, {"status": "invalid"})):
            status, body = self.get("/ready")
        self.assertEqual((status, body["checks"]["runtime_bundle"]), (200, "last_known_good"))

    def test_storage_failure_on_get_returns_500(self):
        self.auth(60)
        with mock.patch("agent.investigations.list_cases", side_effect=RuntimeError("down")), \
                self.assertLogs(serve.logger, "ERROR"):
            self.assertEqual(self.get("/cases", "token"), (500, {"error": "internal_error"}))

    def test_stop_waits_for_requests_in_progress(self):
        started, release, result = threading.Event(), threading.Event(), []

        def slow():
            started.set()
            release.wait(5)
            return True, {}

        with mock.patch("agent.service_ready.readiness", slow):
            client = threading.Thread(target=lambda: result.append(self.get("/ready")))
            client.start()
            self.assertTrue(started.wait(5))
            self.server.shutdown()
            threading.Timer(0.2, release.set).start()
            self.server.drain(5)
        client.join(5)
        self.assertEqual(result, [(200, {"ready": True, "checks": {}})])

    def test_case_projector_keeps_running_through_an_outage(self):
        class Stop(BaseException):
            pass

        sleeps = mock.Mock(side_effect=[None, None, None, Stop])
        project = mock.Mock(side_effect=[OSError("down"), OSError("down"), None, None])
        with mock.patch.object(case_worker, "_project", project), mock.patch.object(case_worker.time, "sleep", sleeps), \
                mock.patch("sys.argv", ["case_worker"]), mock.patch("sys.stderr"), self.assertRaises(Stop):
            case_worker.main()
        self.assertEqual([c.args[0] for c in sleeps.call_args_list], [2, 4, 1, 1])
        with mock.patch.object(case_worker, "_project", side_effect=OSError("down")), \
                mock.patch("sys.argv", ["case_worker", "--once"]), self.assertRaises(OSError):
            case_worker.main()


if __name__ == "__main__":
    unittest.main()
