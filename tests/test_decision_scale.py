"""Per-decision work must not grow with the size of rule tables, bundles or replays."""
import copy
import json
import os
import time
from unittest import mock

from agent import compute_budget, engine, runtime_bundle
from agent.compute_admission import DEFAULT_CONTRACT
from agent.compute_budget import ComputeBudgetExceeded, feature_budget
from agent.tools import backtest, datasource, featurelib
from agent.tools.blacklist import active_records
from tests.test_decision_path_reliability import DecisionPathCase


class LookupOnly(dict):
    """A large table: reading one key is fine, walking all of it is not."""
    def _walk(self, *_):
        raise AssertionError("whole table was read for one decision")
    __iter__ = items = keys = values = copy = _walk


def row(value, color="black", **extra):
    return dict({"dimension": "ip", "value": value, "list": color, "reason": "r"}, **extra)


class DecisionScaleTests(DecisionPathCase):
    def test_a_decision_reads_only_its_own_rows(self):
        now = time.time()
        tables = {"accounts.json": LookupOnly(u1={"registered_at": now - 3600}, _comment="x"),
                  "device_intel.json": LookupOnly(emu={"is_emulator": True}, _comment="x")}
        load = datasource._load_json
        with mock.patch.object(datasource, "_load_json", lambda p: tables.get(p.name) or load(p)):
            result = self.decide("e1", type="order", amount=500, device_id="emu")
            self.assertEqual((result["action"], result["rules"], result["degraded"]),
                             ("reject", ["R004", "R006"], False))
            self.assertIsNone(datasource.account_record("_comment"))
            self.assertIsNone(datasource.account_record("unknown"))

    def test_list_index_follows_updates_and_keeps_order(self):
        path = self.data / "blacklist.json"
        first = [row("1.1.1.1", "gray"), row("2.2.2.2"), row("1.1.1.1", "black"), row(5)]
        datasource.atomic_write_json(path, first)
        self.assertEqual([r["list"] for r in active_records("ip", "1.1.1.1")], ["gray", "black"])
        self.assertEqual(len(active_records("ip", 5)), 1)
        self.assertEqual(active_records("uid", "1.1.1.1"), [])
        datasource.atomic_write_json(path, first[1:2])
        self.assertEqual(active_records("ip", "1.1.1.1"), [])
        self.assertEqual(len(active_records("ip", "2.2.2.2")), 1)

    def test_signed_bundle_is_not_copied_or_changed_by_a_decision(self):
        bundle = {"policy": {}, "strategy": {}, "model": {}, "graph": {}, "versions": {"policy": "p1"},
                  "feature": {"catalog_version": featurelib.FEATURE_CATALOG_VERSION,
                              "compute_contract": DEFAULT_CONTRACT},
                  "list": {"records": [row("9.9.9.9")]}}
        manifest = {"activation": {"id": "a1"}, "bundle": bundle}
        before, copied, real = json.dumps(manifest), [], copy.deepcopy
        def deepcopy(value, *args):
            copied.append(value is bundle or value is manifest or value is bundle["model"])
            return real(value, *args)
        with mock.patch.object(runtime_bundle, "_load", lambda: (manifest, None)), \
                mock.patch("copy.deepcopy", deepcopy):
            result = self.decide("e1", ip="9.9.9.9")
        self.assertEqual((result["action"], result["rules"]), ("reject", ["R001"]))
        self.assertFalse(any(copied))
        self.assertEqual(json.dumps(manifest), before)

    def test_refreshed_tables_are_parsed_before_the_deadline_starts(self):
        load, budgeted = datasource._load_json, []
        def spy(path):
            hit = datasource._cache.get(path)
            if path.exists() and not (hit and hit[0] == datasource.file_sig(path)):
                budgeted.append((path.name, compute_budget.current_budget() is not None))
            return load(path)
        self.write("accounts", {"u1": {"registered_at": 0}})
        with mock.patch.object(datasource, "_load_json", spy):
            self.decide("e1", type="order", amount=5)
        self.assertIn(("accounts.json", False), budgeted)
        self.assertNotIn(("accounts.json", True), budgeted)


class ReplayScaleTests(DecisionPathCase):
    def setUp(self):
        super().setUp()
        self.events = [{"uid": "u%d" % i, "ip": "1.1.1.1", "device_id": "d", "type": kind, "ts": 100 + i, "amount": 5}
                       for i in range(50) for kind in ("login", "order")]
        self.write("events_sample", self.events)
        self.write("labels", {"u%d" % i: {"label": "fraud" if i % 2 else "normal"} for i in range(50)})
        backtest._VERDICT_CACHE.clear()

    def test_history_is_loaded_once_per_replay(self):
        for url in ("", "http://127.0.0.1:1/unreachable"):
            with self.subTest(url=url), mock.patch.dict(os.environ, {"FK_ENGINE_DRYRUN_URL": url}), \
                    mock.patch.object(datasource, "load_events", wraps=datasource.load_events) as direct, \
                    mock.patch.object(featurelib, "load_events", wraps=featurelib.load_events) as indexed:
                results = engine.evaluate_batch(self.events)
            self.assertEqual(len(results), len(self.events))
            self.assertEqual((direct.call_count, indexed.call_count), (1, 1))

    def test_loading_history_is_not_charged_to_one_decision(self):
        real = datasource.load_events
        def slow(**kwargs):
            time.sleep(0.6)  # The test deadline is 500 ms.
            return real(**kwargs)
        with mock.patch.object(datasource, "load_events", slow), \
                mock.patch.object(backtest, "load_events", slow):
            self.assertEqual(backtest.backtest()["accounts_evaluated"], 50)

    def test_postgres_history_load_gets_a_usable_statement_timeout(self):
        db = mock.MagicMock()
        with mock.patch("agent.storage.postgres", return_value=True):
            with compute_budget.replay_input(), compute_budget.sql_budget(db):
                pass
        timeouts = [c.args[1][0] for c in db.raw.execute.call_args_list if len(c.args) > 1]
        self.assertGreater(int(timeouts[0]), DEFAULT_CONTRACT["deadline_ms"])

    def test_replay_still_refuses_history_above_the_input_limit(self):
        with mock.patch.dict(DEFAULT_CONTRACT, {"max_history_events": 20, "max_account_events": 20}):
            with self.assertRaises(ComputeBudgetExceeded):
                backtest.backtest()
            self.assertTrue(all(r["degraded"] for r in engine.evaluate_batch(self.events)))

    def test_index_admitted_under_looser_limits_is_not_reused(self):
        with feature_budget():
            featurelib.warm_event_index()
        tight = {**DEFAULT_CONTRACT, "max_history_events": 20, "max_account_events": 20}
        with self.assertRaises(ComputeBudgetExceeded):
            with feature_budget(tight):
                featurelib.warm_event_index()
