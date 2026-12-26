import json
import os
import time
import unittest
from contextlib import closing
from unittest import mock

import serve
from agent import collector, device_graph_shadow, graph_risk, investigations
from agent.sdk_signal_evidence import project_sdk_signals
from agent.tenancy import AuthContext, data_context
from tests.test_decision_path_reliability import DecisionPathCase


def observation(state, now):
    signal = {"i": "emulator_behavior", "s": 40, "st": state}
    return {
        "tenant_id": "tenant", "app_id": "app", "device_id": "dev", "entity_generation": "1",
        "uid": "u1", "identity_trust": "server_bound", "verification": "verified_mac",
        "recorded_at": now, "observed_at": now, "evidence_id": "ev1",
        "hardware_attributes": {"model": "emulator"},
        "sdk_signal_evidence": project_sdk_signals({"sg": [signal]}),
    }


class ShadowSignalTests(unittest.TestCase):
    def test_only_explicit_positive_hard_signal_hits(self):
        for state, expected in (
            ({"t": "hard", "d": False}, "available"),
            ({"t": "hard", "d": 1}, "invalid"),
            ({"t": "soft", "c": 1}, "no_hard_signal"),
            ({"t": "unavailable"}, "no_hard_signal"),
            (None, "no_hard_signal"),
        ):
            with self.subTest(state=state):
                audit = device_graph_shadow.evaluate(observation(state, 100), None, 100)
                self.assertEqual((audit["device_status"], audit["hits"]), (expected, []))

    def test_skip_unbound_or_future_report(self):
        obs = observation({"t": "hard", "d": True}, 100)
        for patch in ({"identity_trust": "asserted"}, {"verification": None}, {"recorded_at": 101}):
            audit = device_graph_shadow.evaluate({**obs, **patch}, None, 100)
            self.assertEqual((audit["device_status"], audit["hits"]), ("unavailable", []))

    def test_only_complete_current_matching_primary_graph_counts(self):
        obs = observation(None, 990)
        graph = {
            "feature_refresh_status": "current", "feature_computed_at": 998, "as_of": 990,
            "interpretation": "association_features_only", "truncated": False,
            "device_id": "dev", "entity_generation": "1", "community_id": "c",
            "risk_tags": ["identity_churn", "unknown"],
        }
        audit = device_graph_shadow.evaluate(obs, graph, 1000)
        self.assertEqual(audit["hits"], ["GRAPH_IDENTITY_CHURN"])
        for patch in ({"feature_refresh_status": "refreshing"}, {"truncated": True},
                      {"device_id": "other"}, {"entity_generation": "2"}, {"community_id": None},
                      {"feature_computed_at": 699, "as_of": 690}, {"feature_computed_at": 1001},
                      {"as_of": 1001}, {"shadow_of": "community_v1"}):
            with self.subTest(patch=patch):
                audit = device_graph_shadow.evaluate(obs, {**graph, **patch}, 1000)
                self.assertNotEqual(audit["graph_status"], "current")
                self.assertEqual(audit["hits"], [])


class ShadowDecisionTests(DecisionPathCase):
    def setUp(self):
        super().setUp()
        self.now = time.time()
        self.ctx = AuthContext("api", "tenant", "app", str(self.data), "business",
                               ("decisions.write",), self.now + 600)
        self.write("auth", {"0" * 64: {**vars(self.ctx), "data_dir": str(self.data)}})
        os.environ["FK_AUTH_CONFIG"] = str(self.data / "auth.json")
        self.db = collector._database()
        self.addCleanup(self.db.close)
        self.event = {"type": "login", "uid": "u1", "ts": self.now,
                      "event_id": "login", "report_ids": ["r1"]}
        self.obs = observation({"t": "hard", "d": True}, self.now - 2)
        self.save_report("r1", self.obs)

    def save_report(self, report_id, obs):
        self.db.execute("INSERT INTO evidence VALUES (?, 'tenant', 'app', NULL, NULL, '', ?, ?)",
                        (obs["evidence_id"], obs["recorded_at"], json.dumps(obs)))
        self.db.execute("INSERT INTO report_receipts VALUES ('tenant','app',?,'',?,?,'sdk','{}')",
                        (report_id, obs["evidence_id"], report_id))
        self.db.commit()

    def post(self, **fields):
        handler = mock.Mock(auth_context=self.ctx)
        serve.Handler._scoped_post(handler, {**self.event, **fields}, b"", "/decide")
        code, body = handler._json.call_args.args
        self.assertEqual(code, 200, body)
        return body

    def record(self):
        record, = self.db.execute("SELECT record FROM decisions").fetchone()
        return json.loads(record)

    def test_hits_are_audit_only_and_replay_preserves_snapshot(self):
        for uid in ("u1", "u2", "u3"):
            graph_risk.ingest_observation({**self.obs, "uid": uid, "evidence_id": uid})
        with mock.patch.object(serve, "_compute", wraps=serve._compute) as compute:
            public = self.post()
        record = self.record()
        shadow = record["device_graph_shadow"]
        self.assertEqual(shadow["hits"], ["SDK_EMULATOR_BEHAVIOR", "GRAPH_SHARED_DEVICE",
                                          "GRAPH_DENSE_SUBGRAPH"])
        self.assertEqual((record["action"], record["rules"], record["hits"]), ("pass", [], []))
        self.assertEqual(public["action"], "pass")
        history = json.loads(self.db.execute("SELECT body FROM events").fetchone()[0])
        for view in (public, compute.call_args.args[0], record["event"], history):
            self.assertNotIn("device_graph_shadow", view)
            self.assertNotIn("sdk_signal_evidence", view)
        with mock.patch.object(graph_risk, "lookup", side_effect=AssertionError("recomputed")):
            self.assertTrue(self.post()["idempotent_replay"])
        self.assertEqual(self.record(), record)
        self.assertEqual(json.loads(self.db.execute("SELECT body FROM outbox").fetchone()[0]), record)
        self.assertEqual(json.loads((self.data / "out/serve_decisions.jsonl").read_text()), record)

    def test_latest_bound_report_and_missing_graph(self):
        later = observation({"t": "hard", "d": False}, self.now - 1)
        self.save_report("r2", {**later, "evidence_id": "ev2"})
        self.post(report_ids=["r2", "r1"])
        audit = self.record()["device_graph_shadow"]
        self.assertEqual((audit["evidence_id"], audit["hits"], audit["graph_status"]),
                         ("ev2", [], "pending_or_stale"))

    def test_client_fields_cannot_create_audit_hits(self):
        self.post(report_ids=[], sdk_signal_evidence=self.obs["sdk_signal_evidence"],
                  server_graph={"risk_tags": ["shared_device"]},
                  device_graph_shadow={"hits": ["SDK_EMULATOR_BEHAVIOR"]})
        audit = self.record()["device_graph_shadow"]
        self.assertEqual((audit["hits"], audit["device_status"], audit["graph_status"]),
                         ([], "no_report", "no_report"))

    def test_shadow_error_does_not_override_rejection(self):
        self.write("device_intel", {"dev": {"is_emulator": True}})
        with mock.patch.object(device_graph_shadow, "_device", side_effect=ValueError):
            self.assertEqual(self.post()["action"], "reject")
        self.assertEqual(self.record()["device_graph_shadow"]["device_status"], "error")

    def test_shadow_hits_are_hidden_from_case_review(self):
        self.write("device_intel", {"dev": {"is_emulator": True}})
        self.assertEqual(self.post()["action"], "reject")
        with data_context(self.ctx):
            self.assertEqual(investigations.consume_decision_outbox(), 1)
            with closing(investigations._db(readonly=True)) as db:
                snapshot = json.loads(db.execute("SELECT snapshot FROM investigation_tasks").fetchone()[0])
                revision = json.loads(db.execute("SELECT body FROM case_revisions").fetchone()[0])
        self.assertEqual(snapshot, revision)
        decision = self.record()
        self.assertEqual(decision.pop("device_graph_shadow")["hits"], ["SDK_EMULATOR_BEHAVIOR"])
        self.assertNotIn("device_graph_shadow", snapshot["decision"])
        self.assertEqual(snapshot["decision"], decision)
