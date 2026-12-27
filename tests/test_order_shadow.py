"""Order shadow rules are recorded for audit and never change a decision."""
import json
import os
import time
from contextlib import closing
from unittest import mock

import serve
from agent import investigations, order_shadow
from agent.compute_admission import DEFAULT_CONTRACT
from agent.compute_budget import ComputeBudgetExceeded, feature_budget
from agent.tenancy import AuthContext, data_context
from agent.tools import online_store
from tests.test_decision_path_reliability import DecisionPathCase


class OrderShadowTests(DecisionPathCase):
    def setUp(self):
        super().setUp()
        self.now = time.time() - 100

    def order(self, uid, at=0, **fields):
        """Decide one order through the server path and return its stored record."""
        event_id = "%s-%s" % (uid, at)
        event = {"event_id": event_id, "uid": uid, "type": "order", "amount": 5,
                 "device_id": "d1", "ts": self.now + at, **fields}
        self.public = serve._decide(event, received_at=time.time(), source_kind="business")
        with closing(online_store.connect()) as db:
            row = db.execute("SELECT record FROM decisions WHERE event_id=?", (event_id,)).fetchone()
        return json.loads(row[0])

    def test_third_account_on_a_device_hits_without_changing_the_decision(self):
        with mock.patch.object(serve, "_compute", wraps=serve._compute) as compute:
            records = [self.order(uid, i) for i, uid in enumerate(("u1", "u2", "u2", "u3", "u4"))]
        self.assertEqual([r["order_shadow"]["hits"] for r in records],
                         [[], [], [], ["ORDER_SHARED_DEVICE"], ["ORDER_SHARED_DEVICE"]])
        self.assertEqual({(r["action"], len(r["hits"]), r["degraded"]) for r in records}, {("pass", 0, False)})
        self.assertEqual(records[-1]["order_shadow"]["device_trust"], "asserted")
        for view in (self.public, compute.call_args.args[0], records[-1]["event"]):
            self.assertNotIn("order_shadow", view)

    def test_only_same_device_same_scope_and_earlier_accounts_count(self):
        for i, uid in enumerate(("u1", "u2")):
            self.order(uid, 50 + i)
        self.assertEqual(self.order("u3", 10)["order_shadow"]["hits"], [])
        self.assertEqual(self.order("u4", 60, device_id="d2")["order_shadow"]["hits"], [])
        event = {"event_id": "x", "uid": "u5", "type": "order", "amount": 5, "device_id": "d1", "ts": self.now + 90}
        record, _ = online_store.decide(event, "op", serve._compute, scope=("other", "app"),
                                        source_kind="business", received_at=time.time())
        self.assertEqual(record["order_shadow"]["hits"], [])

    def test_order_right_after_signup(self):
        self.write("accounts", {"fast": {"registered_at": self.now - 5}, "slow": {"registered_at": self.now - 6},
                                "future": {"registered_at": self.now + 1}})
        seen = {}
        for uid in ("fast", "slow", "future", "nobody"):
            shadow = self.order(uid, device_id=uid)["order_shadow"]
            seen[uid] = (shadow["account_status"], shadow["hits"])
        self.assertEqual(seen, {
            "fast": ("available", ["ORDER_RIGHT_AFTER_SIGNUP"]), "slow": ("available", []),
            "future": ("invalid", []), "nobody": ("missing", [])})

    def test_incomplete_devices_are_reported_not_treated_as_clean(self):
        self.assertEqual(self.order("u1", 1, device_id=None)["order_shadow"]["device_status"], "missing")
        self.assertEqual(self.order("u1", 2, device_id="d" * 300)["order_shadow"]["device_status"], "invalid")
        self.assertNotIn("order_shadow", self.order("u1", 3, type="login"))

    def test_longer_ids_sharing_a_prefix_are_other_devices(self):
        for i, uid in enumerate(("u1", "u2")):
            self.order(uid, i, device_id="d" * 256 + uid)
        self.assertEqual(self.order("u3", 5, device_id="d" * 256)["order_shadow"]["hits"], [])

    def test_slow_seeks_stop_at_the_deadline(self):
        db = mock.Mock(dialect="postgres")
        def seek(*_):
            time.sleep(0.03)
            return mock.Mock(fetchone=lambda: ("u%d" % db.execute.call_count, self.now + 99))
        db.execute.side_effect = seek
        with self.assertRaises(ComputeBudgetExceeded), feature_budget({**DEFAULT_CONTRACT, "deadline_ms": 50}):
            order_shadow._device(db, "t", "a", {"uid": "u", "device_id": "d", "ts": self.now}, [])
        self.assertLess(db.execute.call_count, 4)

    def test_failure_never_changes_the_official_decision(self):
        with mock.patch.object(order_shadow, "_device", side_effect=ValueError), self.assertLogs(order_shadow.logger):
            record = self.order("u1", device_id="emu")
        self.assertEqual(record["action"], "reject")
        self.assertEqual((record["order_shadow"]["device_status"], record["order_shadow"]["hits"]), ("error", []))

    def test_device_lookup_uses_its_index(self):
        self.order("u1")
        statements = []
        with closing(online_store.connect()) as db:
            db.set_trace_callback(statements.append)
            order_shadow._device(db, "t", "a", {"uid": "u", "device_id": "d1", "ts": 1}, [])
            db.set_trace_callback(None)
            plan = " ".join(r[3] for r in db.execute("EXPLAIN QUERY PLAN " + statements[0]))
        self.assertIn("events_device_account", plan)
        self.assertNotIn("TEMP B-TREE", plan)

    def test_reviewers_do_not_see_hits(self):
        context = AuthContext("w", "tenant", "app", str(self.data), "business",
                              ("cases.run", "cases.read"), time.time() + 600)
        self.write("auth", {"0" * 64: {**vars(context), "data_dir": str(self.data)}})
        self.write("accounts", {"u1": {"registered_at": self.now}})
        os.environ["FK_AUTH_CONFIG"] = str(self.data / "auth.json")
        with data_context(context):
            event = {"event_id": "x", "uid": "u1", "type": "order", "amount": 5, "device_id": "emu", "ts": self.now}
            record, _ = online_store.decide(event, "op", serve._compute, scope=("tenant", "app"),
                                            source_kind="business", received_at=time.time())
            self.assertEqual(record["order_shadow"]["hits"], ["ORDER_RIGHT_AFTER_SIGNUP"])
            investigations.consume_decision_outbox()
            with closing(investigations._db()) as db:
                stored = json.dumps([list(map(str, r)) for t in ("cases", "investigation_tasks")
                                     for r in db.execute("SELECT * FROM " + t)])
        self.assertIn("u1", stored)
        self.assertNotIn("ORDER_RIGHT_AFTER_SIGNUP", stored)
