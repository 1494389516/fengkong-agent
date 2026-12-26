"""Exporting pending decisions must not depend on how many were already exported."""
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agent.tools import online_store


class OutboxExportCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)
        patcher = mock.patch.dict(os.environ, {"FK_DATA_DIR": tmp.name, "FK_STORAGE_BACKEND": "sqlite"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def insert(self, db, decision_id, exported=0):
        body = json.dumps({"decision_id": decision_id, "action": "pass",
                           "business_event_id": decision_id, "event": {"uid": "u1"}})
        db.execute("INSERT INTO outbox VALUES (?,?,?)", (decision_id, body, exported))
        db.commit()

    def test_existing_database_gains_index_used_by_export(self):
        with sqlite3.connect(self.data / "online.sqlite3") as old:
            old.execute("CREATE TABLE outbox (decision_id TEXT PRIMARY KEY, body TEXT NOT NULL, "
                        "exported INTEGER DEFAULT 0)")
            self.insert(old, "done", exported=1)
        old.close()
        db = online_store.connect()
        self.addCleanup(db.close)
        self.insert(db, "new")
        statements = []
        real_connect = online_store.connect

        def traced():
            conn = real_connect()
            conn.set_trace_callback(statements.append)
            return conn

        with mock.patch.object(online_store, "connect", traced):
            online_store.export_outbox(self.data / "log.jsonl")
        query = next(s for s in statements if s.startswith("SELECT decision_id,body FROM outbox"))
        plan = " ".join(row[3] for row in db.execute("EXPLAIN QUERY PLAN " + query))
        self.assertIn("outbox_pending", plan)
        self.assertNotIn("TEMP B-TREE", plan)

    def test_exports_in_commit_order_once(self):
        db = online_store.connect()
        self.addCleanup(db.close)
        for decision_id in ("c", "a", "b"):
            self.insert(db, decision_id)
        log = self.data / "log.jsonl"
        online_store.export_outbox(log)
        online_store.export_outbox(log)
        exported = [json.loads(line)["decision_id"] for line in log.read_text().splitlines()]
        self.assertEqual(exported, ["c", "a", "b"])
        self.assertEqual(db.execute("SELECT COUNT(*) FROM outbox WHERE exported=0").fetchone(), (0,))


if __name__ == "__main__":
    unittest.main()
