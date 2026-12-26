"""Missing rule data, remote-call budgets and online reconciliation."""
import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import serve
from agent import engine, runtime_bundle
from agent.compute_admission import DEFAULT_CONTRACT
from agent.compute_budget import ComputeBudgetExceeded, feature_budget
from agent.tools import policy, reconcile
from agent.tools.datasource import event_snapshot, load_decisions
from agent.tools.rules import rule_eval

EMULATOR = {"emu": {"is_emulator": True}}


class DecisionPathCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)
        for name, value in (("blacklist", []), ("thresholds", []), ("accounts", {}),
                            ("device_intel", EMULATOR)):
            self.write(name, value)
        patcher = mock.patch.dict(os.environ, {
            "FK_DATA_DIR": tmp.name, "FK_SERVE_LOG_PATH": str(self.data / "log.jsonl")})
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in ("FK_AUTH_CONFIG", "FK_ENGINE_DRYRUN_URL", "FK_ENGINE_MODEL_URL"):
            os.environ.pop(name, None)
        # The production 50 ms deadline is wall-clock time, so slow CI runners would hit it.
        deadline = mock.patch.dict(DEFAULT_CONTRACT, {"deadline_ms": 500})
        deadline.start()
        self.addCleanup(deadline.stop)
        engine.reset_circuit()
        self.addCleanup(engine.reset_circuit)
        reconcile._cache.clear()
        self.addCleanup(reconcile._cache.clear)

    def write(self, name, value):
        (self.data / (name + ".json")).write_text(json.dumps(value), encoding="utf-8")

    def decide(self, event_id, uid="u1", **fields):
        now = time.time()
        event = {"event_id": event_id, "uid": uid, "type": "login", "ts": now, **fields}
        return serve._decide(event, received_at=now, source_kind="business")

    def remote(self, delay, body):
        class Remote(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                time.sleep(delay)
                raw = json.dumps(body).encode()
                try:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                except OSError:
                    pass

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Remote)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return "http://127.0.0.1:%d/" % server.server_port


class MissingRuleDataTests(DecisionPathCase):
    def test_missing_device_intel_reviews_instead_of_passing(self):
        self.assertEqual(self.decide("e1", device_id="emu")["action"], "reject")
        (self.data / "device_intel.json").unlink()
        result = self.decide("e2", device_id="emu")
        self.assertEqual(result["action"], "review")
        self.assertTrue(result["degraded"])
        self.assertTrue(result["escalate_to_human"])
        self.assertIn("RULE_DATA_UNAVAILABLE", result["reason_codes"])
        self.assertEqual(result["components"]["device_intel"]["status"], "unavailable")

    def test_missing_accounts_only_affects_orders(self):
        (self.data / "accounts.json").unlink()
        self.assertEqual(self.decide("e1")["action"], "pass")
        order = self.decide("e2", type="order", amount=50)
        self.assertEqual((order["action"], order["degraded"]), ("review", True))

    def test_empty_file_and_unknown_device_are_not_missing(self):
        self.write("device_intel", {})
        result = self.decide("e1", device_id="emu")
        self.assertEqual((result["action"], result["degraded"]), ("pass", False))

    def test_disabled_rule_does_not_need_its_data(self):
        (self.data / "device_intel.json").unlink()
        self.write("thresholds", [{"version": 1, "effective_from": 0, "values": {
            "r006_reject_emulator": 0, "r006_reject_rooted": 0, "r006_reject_hook": 0}}])
        self.assertFalse(self.decide("e1", device_id="emu")["degraded"])

    def test_offline_evaluation_reports_but_keeps_action(self):
        (self.data / "device_intel.json").unlink()
        self.write("events_sample", [])
        result = rule_eval({"uid": "u1", "device_id": "emu", "type": "login", "ts": 1})
        self.assertEqual((result["action"], result["degraded"]), ("pass", True))


class RemoteBudgetTests(DecisionPathCase):
    def test_remote_engine_slower_than_feature_deadline_is_used(self):
        os.environ["FK_ENGINE_DRYRUN_URL"] = self.remote(
            0.7, {"action": "reject", "hits": [], "policy_version": "p"})
        result = self.decide("e1")
        self.assertEqual((result["action"], result["degraded"]), ("reject", False))

    def test_remote_model_slower_than_feature_deadline_is_used(self):
        self.write("model_registry", [{"name": "m", "version": "1", "status": "champion"}])
        os.environ["FK_ENGINE_MODEL_URL"] = self.remote(
            0.7, {"score": 0.99, "model_version": "m 1"})
        result = self.decide("e1")
        self.assertEqual((result["action"], result["rules"], result["degraded"]),
                         ("reject", ["R007"], False))

    def test_external_budget_bounds_wait_and_falls_back_to_local_rules(self):
        os.environ["FK_ENGINE_DRYRUN_URL"] = self.remote(
            1.0, {"action": "pass", "hits": [], "policy_version": "p"})
        with mock.patch.dict(os.environ, {"FK_ENGINE_EXTERNAL_BUDGET_MS": "100"}):
            started = time.monotonic()
            result = self.decide("e1", device_id="emu")
        self.assertLess(time.monotonic() - started, 0.8)
        self.assertEqual((result["action"], result["rules"], result["degraded"]),
                         ("reject", ["R006"], True))

    def test_external_budget_is_cumulative_and_feature_deadline_still_applies(self):
        with mock.patch.dict(os.environ, {"FK_ENGINE_EXTERNAL_BUDGET_MS": "60"}):
            with feature_budget({**DEFAULT_CONTRACT, "deadline_ms": 50}) as budget:
                with budget.external_call(10) as timeout:
                    self.assertLessEqual(timeout, 0.06)
                    time.sleep(0.07)
                budget.check()
                with self.assertRaises(TimeoutError):
                    with budget.external_call(10):
                        pass
        with self.assertRaises(ComputeBudgetExceeded):
            with feature_budget({**DEFAULT_CONTRACT, "deadline_ms": 50}):
                time.sleep(0.07)


class OnlineReconcileTests(DecisionPathCase):
    def test_online_decisions_are_reconciled(self):
        # 频控规则依赖历史:重放必须取到与判定时相同的账号事件。
        actions = [self.decide("c%d" % i, type="coupon_claim")["action"] for i in range(12)]
        self.assertIn("review", actions)
        self.decide("d1", uid="u2", device_id="emu")
        result = reconcile.reconcile()
        self.assertEqual((result["compared"], result["agree"], result["skipped_decisions"]), (13, 13, 0))
        self.assertTrue(result["trusted"])
        self.assertIs(reconcile.reconcile(), result)

    def test_drift_from_online_decisions_is_distrusted_and_refreshed(self):
        self.decide("e1", device_id="emu")
        self.assertTrue(reconcile.reconcile()["trusted"])
        self.write("device_intel", {"other": {"is_emulator": True}})
        result = reconcile.reconcile()
        self.assertFalse(result["trusted"])
        self.assertEqual(result["mismatches"][0]["prod"], "reject")
        self.decide("e2")
        self.assertEqual(reconcile.reconcile()["compared"], 2)

    def test_incomparable_decisions_never_look_trusted(self):
        (self.data / "device_intel.json").unlink()
        self.decide("e1", device_id="emu")
        self.assertIsNone(reconcile.reconcile())
        self.assertFalse(reconcile.consistency_check()["available"])

    def test_strategy_release_does_not_count_as_mismatch(self):
        self.decide("e1", type="order", amount=500)
        self.write("strategy_registry", [{"strategy_name": "s", "version": "2", "status": "active",
                                          "thresholds": {"r003_high_amount": 100}}])
        self.assertEqual(self.decide("e2", uid="u2", type="order", amount=500)["action"], "review")
        result = reconcile.reconcile()
        self.assertEqual((result["compared"], result["agree"], result["skipped_decisions"]), (1, 1, 1))

    def test_read_only_data_directory_still_reports(self):
        self.decide("e1", device_id="emu")
        with mock.patch.object(reconcile, "_save_queue", side_effect=OSError("read-only")):
            self.assertTrue(reconcile.reconcile()["trusted"])

    def test_file_log_is_used_without_online_decisions(self):
        self.write("events_sample", [{"uid": "u1", "ts": 1, "type": "login"}])
        self.write("decisions_log", {"decisions": [{"uid": "u1", "ts": 1, "action": "pass"}]})
        self.assertEqual(reconcile.reconcile()["compared"], 1)

    def test_file_log_without_comparable_decisions_is_unverified(self):
        event = {"uid": "u1", "ts": 1, "type": "login"}
        decision = {"uid": "u1", "ts": 1, "action": "pass"}
        for events, decisions in (([event], []), ([], [decision])):
            with self.subTest(events=events, decisions=decisions):
                self.write("events_sample", events)
                self.write("decisions_log", {"decisions": decisions})
                reconcile._cache.clear()
                self.assertFalse(reconcile.consistency_check()["available"])
                self.assertFalse((reconcile.sim_trust() or {}).get("trusted", False))

    def test_ticket_closes_only_after_a_matching_replay(self):
        event = {"uid": "u1", "ts": 1, "type": "login"}
        other = {"uid": "u2", "ts": 2, "type": "login"}

        def ticket_status(events, action):
            self.write("events_sample", events)
            self.write("decisions_log", {"decisions": [
                {"uid": "u1", "ts": 1, "action": action}, {"uid": "u2", "ts": 2, "action": "pass"}]})
            reconcile._cache.clear()
            reconcile.reconcile()
            return reconcile.mismatch_queue()["items"][0]["status"]

        self.assertEqual(ticket_status([event, other], "reject"), "open")
        self.assertEqual(ticket_status([other], "reject"), "open")
        self.assertEqual(ticket_status([], "reject"), "open")
        self.assertEqual(ticket_status([event, other], "pass"), "stale")

    def test_simultaneous_online_decisions_get_separate_tickets(self):
        now = time.time() - 1
        ids = {self.decide(e, ts=now, device_id="emu")["decision_id"] for e in ("e1", "e2")}
        self.write("device_intel", {"other": {"is_emulator": True}})
        self.assertEqual(reconcile.reconcile()["mismatch_queue"]["open"], 2)
        self.assertEqual({i["key"] for i in reconcile.mismatch_queue()["items"]}, ids)
        reconcile.mismatch_resolve(min(ids), "known_diff")
        self.assertEqual(reconcile.mismatch_queue()["stats"]["open"], 1)

    def test_repeated_log_rows_count_one_event(self):
        self.write("events_sample", [{"uid": "u%d" % i, "ts": i, "type": "login"} for i in (1, 2, 3)])
        ok = {"uid": "u1", "ts": 1, "action": "pass"}
        self.write("decisions_log", {"decisions": [ok, ok, ok, {"uid": "u2", "ts": 2, "action": "reject"}]})
        result = reconcile.reconcile()
        self.assertEqual((result["compared"], result["mismatch_rate"], result["uncovered_events"]), (2, 0.5, 1))

    def test_log_rows_with_distinct_decision_ids_all_count(self):
        self.write("events_sample", [{"uid": "u1", "ts": 1, "type": "login"}])
        self.write("decisions_log", {"decisions": [
            {"decision_id": i, "uid": "u1", "ts": 1, "action": "reject"} for i in ("d1", "d2", "d2")]})
        result = reconcile.reconcile()
        self.assertEqual((result["compared"], len(result["mismatches"]), result["uncovered_events"]), (2, 2, 0))
        self.assertEqual(result["mismatch_queue"]["open"], 1)

    def test_threshold_override_neither_reads_nor_writes_the_cache(self):
        self.write("events_sample", [{"uid": "u1", "ts": 1, "type": "order", "amount": 500}])
        self.write("decisions_log", {"decisions": [{"uid": "u1", "ts": 1, "action": "pass"}]})
        cached = reconcile.reconcile()
        self.assertTrue(cached["trusted"])
        self.assertIs(reconcile.reconcile(), cached)
        previous = policy.set_overrides({"r003_high_amount": 100})
        try:
            self.assertFalse(reconcile.reconcile()["trusted"])
        finally:
            policy.restore_overrides(previous)
        self.assertTrue(reconcile.reconcile()["trusted"])
        self.assertEqual(reconcile.mismatch_queue()["stats"]["total"], 0)

    def test_remote_decisions_are_compared_with_the_local_simulator(self):
        os.environ["FK_ENGINE_DRYRUN_URL"] = self.remote(0, {"action": "pass"})
        self.assertEqual(self.decide("e1", device_id="emu")["action"], "pass")
        self.decide("e2", uid="u2")
        result = reconcile.reconcile()
        self.assertEqual((result["compared"], result["agree"]), (2, 1))
        self.assertEqual(result["mismatches"][0]["local"], "reject")
        self.assertFalse(result["trusted"])

    def test_file_log_with_decision_ids_is_matched_to_events(self):
        self.write("events_sample", [{"uid": "u1", "ts": 1, "type": "login"}])
        self.write("decisions_log", {"decisions": [
            {"decision_id": "d1", "uid": "u1", "ts": 1, "action": "pass"}]})
        self.assertEqual(reconcile.reconcile()["compared"], 1)

    def test_file_log_is_compared_with_the_local_simulator(self):
        os.environ["FK_ENGINE_DRYRUN_URL"] = self.remote(0, {"action": "pass"})
        self.write("events_sample", [{"uid": "u1", "ts": 1, "type": "login", "device_id": "emu"}])
        self.write("decisions_log", {"decisions": [{"uid": "u1", "ts": 1, "action": "pass"}]})
        self.assertEqual(reconcile.reconcile()["mismatches"][0]["local"], "reject")

    def test_model_score_update_refreshes_the_result(self):
        self.write("model_registry", [{"name": "m", "version": "1", "status": "champion"}])
        self.write("model_scores", {"u1": {"score": 0.1, "model_version": "m 1"}})
        os.environ["FK_ENGINE_DRYRUN_URL"] = self.remote(0, {"action": "pass"})
        self.decide("e1")
        self.assertTrue(reconcile.reconcile()["trusted"])
        self.write("model_scores", {"u1": {"score": 0.99, "model_version": "m 1"}})
        self.assertFalse(reconcile.reconcile()["trusted"])

    def test_degraded_file_log_replay_is_not_agreement(self):
        (self.data / "device_intel.json").unlink()
        self.write("events_sample", [{"uid": "u1", "ts": 1, "type": "login", "device_id": "emu"}])
        self.write("decisions_log", {"decisions": [{"uid": "u1", "ts": 1, "action": "pass"}]})
        self.assertIsNone(reconcile.reconcile())
        self.write("events_sample", [{"uid": "u1", "ts": 1, "type": "login", "device_id": "emu"},
                                     {"uid": "u2", "ts": 2, "type": "login"}])
        self.write("decisions_log", {"decisions": [{"uid": "u1", "ts": 1, "action": "pass"},
                                                   {"uid": "u2", "ts": 2, "action": "pass"}]})
        result = reconcile.reconcile()
        self.assertEqual((result["compared"], result["skipped_decisions"], result["uncovered_events"]),
                         (1, 1, 0))

    def test_degraded_replay_still_checks_the_registration_score(self):
        self.write("model_registry", [{"name": "m", "version": "1", "status": "champion"}])
        self.write("model_scores", {"u2": {"score": 0.1, "model_version": "m 1"}})
        self.write("accounts", {"u1": {"register_risk_score": 10}})
        events = [{"uid": "u1", "ts": 1, "type": "login"}, {"uid": "u2", "ts": 2, "type": "login"}]
        log = [{"uid": "u1", "ts": 1, "action": "pass", "register_risk_score": 90},
               {"uid": "u2", "ts": 2, "action": "pass"}]
        for count, trusted in ((2, True), (1, False)):
            with self.subTest(count=count):
                self.write("events_sample", events[:count])
                self.write("decisions_log", {"decisions": log[:count]})
                result = reconcile.reconcile()
                self.assertEqual((result["compared"], result["skipped_decisions"], result["trusted"]),
                                 (count - 1, 1, trusted))
                self.assertIn("integrity_warning", result)
                self.assertEqual(result["mismatch_rate"], 0.0 if trusted else None)
                self.assertEqual(reconcile.consistency_check()["available"], trusted)

    def test_policy_bundle_activation_refreshes_the_file_log_result(self):
        self.write("events_sample", [{"uid": "u1", "ts": 1, "type": "order", "amount": 500}])
        self.write("decisions_log", {"decisions": [{"uid": "u1", "ts": 1, "action": "pass"}]})

        def simulate(event, use_current_policy=False):
            return {"action": "review" if runtime_bundle.current_bundle()["versions"]["policy"] == "2"
                    else "pass", "hits": []}
        trusted = []
        for version in ("1", "2"):
            bundle = {"policy": {}, "versions": {"policy": version}}
            with mock.patch.object(runtime_bundle, "current_bundle", return_value=bundle), \
                    mock.patch.object(engine, "simulate_local", simulate):
                trusted.append(reconcile.reconcile()["trusted"])
        self.assertEqual(trusted, [True, False])

    def test_delayed_event_replays_the_recorded_policy(self):
        now = time.time()
        versions = [{"version": 1, "effective_from": 0, "values": {}},
                    {"version": 2, "effective_from": now - 5, "values": {"r003_high_amount": 100}}]
        self.write("thresholds", versions)
        self.assertEqual(self.decide("late", type="order", amount=500, ts=now - 60)["action"], "review")
        versions.append({"version": 3, "effective_from": time.time(),
                         "values": {"r003_high_amount": 9999}})
        self.write("thresholds", versions)
        result = reconcile.reconcile()
        self.assertEqual((result["compared"], result["agree"]), (1, 1))

    def test_frozen_snapshot_does_not_read_live_decisions(self):
        self.decide("e1")
        with event_snapshot([], "frozen"):
            self.assertIsNone(load_decisions())


if __name__ == "__main__":
    unittest.main()
