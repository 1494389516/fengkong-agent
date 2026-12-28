"""Regression tests for SQL identifier handling and value binding."""
import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from agent.storage import json_text, order_column
from agent.storage.migrate import _sqlite_identifier
from agent.tools import online_store


class SQLInjectionRegressionTests(unittest.TestCase):
    def test_order_column_rejects_injected_alias(self):
        db = mock.Mock(dialect="sqlite")
        self.assertEqual(order_column(db), "rowid")
        self.assertEqual(order_column(db, "c"), "c.rowid")
        self.assertEqual(order_column(mock.Mock(dialect="postgres"), "t"), "t.insertion_order")
        for alias in ("c;DROP TABLE events", "c--", 'c"', "c.x"):
            with self.subTest(alias=alias), self.assertRaises(ValueError):
                order_column(db, alias)

    def test_json_text_rejects_injected_identifier_parts(self):
        db = mock.Mock(dialect="sqlite")
        self.assertEqual(json_text(db, "body", "uid"), "json_extract(body, '$.uid')")
        for column, key in (("body;DROP", "uid"), ("body", "uid' OR '1'='1"), ("body", "uid.x")):
            with self.subTest(column=column, key=key), self.assertRaises(ValueError):
                json_text(db, column, key)

    def test_sqlite_identifier_quotes_embedded_double_quotes(self):
        name = 'unsafe"name'
        quoted = _sqlite_identifier(name)
        self.assertEqual(quoted, '"unsafe""name"')
        db = sqlite3.connect(":memory:")
        try:
            db.execute("CREATE TABLE " + quoted + "(value TEXT)")
            db.execute("INSERT INTO " + quoted + " VALUES (?)", ("ok",))
            self.assertEqual(db.execute("SELECT * FROM " + quoted).fetchall(), [("ok",)])
            self.assertEqual(db.execute("PRAGMA table_info(" + quoted + ")").fetchone()[1], "value")
        finally:
            db.close()
        for invalid in ("", None, 1):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                _sqlite_identifier(invalid)

    def test_online_store_binds_injection_strings_as_values(self):
        payloads = [
            "x' OR 1=1 --",
            'x" OR 1=1 --',
            "x'); DROP TABLE events;--",
            "x' UNION SELECT sqlite_version()--",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"FK_DATA_DIR": tmp, "FK_STORAGE_BACKEND": "sqlite",
                                              "FK_AUTH_CONFIG": ""}):
                inserted = []

                def compute(event, operator):
                    return {"action": "pass", "rules": [], "hits": [], "policy_version": "test"}

                scope = ("tenant' OR 1=1 --", 'app" OR 1=1 --')
                for index, payload in enumerate(payloads):
                    event = {"event_id": payload + str(index), "uid": payload, "type": "login",
                             "ts": time.time(), "device_id": payload}
                    online_store.decide(event, "audit", compute, scope=scope,
                                        source_kind="business", received_at=None)
                    inserted.append(event["event_id"])

                db = online_store.connect()
                try:
                    tables = [r[0] for r in db.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
                    event_count = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                    ids = [r[0] for r in db.execute("SELECT event_id FROM events ORDER BY rowid")]
                    exact_matches = db.execute(
                        "SELECT COUNT(*) FROM events WHERE json_extract(body,'$.uid')=?",
                        (payloads[0],)).fetchone()[0]
                    as_of = time.time() + 10
                    history = online_store.account_history(db, *scope, payloads[0], as_of, 300, as_of)
                    control = online_store.account_history(db, *scope, "anything", as_of, 300, as_of)
                finally:
                    db.close()

        self.assertEqual(tables, ["decisions", "events", "outbox"])
        self.assertEqual(event_count, len(payloads))
        self.assertEqual(ids, inserted)
        self.assertEqual(exact_matches, 1)
        self.assertEqual(len(history), 1)
        self.assertEqual(control, [])


if __name__ == "__main__":
    unittest.main()
