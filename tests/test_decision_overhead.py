import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import psycopg
from psycopg.pq import TransactionStatus

from agent import storage
from agent.tools import datasource


class FakeRaw:
    def __init__(self):
        self.closed = self.broken = False
        self.version = storage.SCHEMA_VERSION
        self.transaction_status = TransactionStatus.IDLE
        self.info = self

    def execute(self, query, params=None):
        if self.broken:
            raise psycopg.OperationalError('server closed the connection')
        return self

    def fetchone(self):
        return (self.version,)

    def close(self):
        self.closed = True


class IdleConnectionTest(unittest.TestCase):
    def setUp(self):
        self.opened = []

        def connect(*args, **kwargs):
            self.opened.append(FakeRaw())
            return self.opened[-1]
        for p in (patch.object(psycopg, 'connect', connect), patch.object(storage, '_idle', [])):
            p.start()
            self.addCleanup(p.stop)

    def open(self, kind='online', tenant='a', **kwargs):
        return storage.PostgresConnection(kind, prefix='fk_' + tenant * 32, url='x', **kwargs)

    def test_reused_after_close_but_never_shared(self):
        first, second = self.open(), self.open()
        self.assertIsNot(first.raw, second.raw)
        raw = first.raw
        first.close()
        first.close()
        third, fourth = self.open(), self.open()
        self.assertIs(third.raw, raw)
        self.assertEqual(len({id(c.raw) for c in (second, third, fourth)}), 3)

    def test_not_reused_across_namespaces(self):
        self.open().close()
        self.open(tenant='b')
        self.assertEqual(len(self.opened), 2)

    def test_other_stores_and_readers_really_close(self):
        for args in ({'kind': 'graph'}, {'readonly': True}):
            self.open(**args).close()
            self.assertTrue(self.opened[-1].closed)

    def test_open_transaction_is_discarded(self):
        db = self.open()
        db.raw.transaction_status = TransactionStatus.INTRANS
        db.close()
        self.assertTrue(self.opened[0].closed)
        self.assertEqual(storage._idle, [])

    def test_dropped_connection_is_replaced(self):
        self.open().close()
        self.opened[0].broken = True
        self.assertIs(self.open().raw, self.opened[1])
        self.assertTrue(self.opened[0].closed)

    def test_schema_version_is_checked_on_reuse(self):
        self.open().close()
        self.opened[0].version = storage.SCHEMA_VERSION + 1
        with self.assertRaises(RuntimeError):
            self.open()
        self.assertTrue(self.opened[0].closed)

    def test_idle_connections_are_capped(self):
        dbs = [self.open() for _ in range(storage.MAX_IDLE + 3)]
        for db in dbs:
            db.close()
        self.assertEqual(len(storage._idle), storage.MAX_IDLE)
        self.assertEqual(sum(raw.closed for raw in self.opened), 3)


class PinnedDataDirTest(unittest.TestCase):
    def test_symlink_switch_applies_to_the_next_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            old, new, link = root / 'old', root / 'new', root / 'link'
            old.mkdir()
            new.mkdir()
            link.symlink_to(old)
            with patch.dict(os.environ, {'FK_DATA_DIR': str(link)}):
                with datasource.pinned_data_dir():
                    self.assertEqual(datasource.data_dir(), old)
                    link.unlink()
                    link.symlink_to(new)
                    self.assertEqual(datasource.data_dir(), old)
                self.assertEqual(datasource.data_dir(), new)


if __name__ == '__main__':
    unittest.main()
