"""Regression tests for datasource.file_lock concurrency and PIT-safe feature health."""
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from agent.tools import datasource, feature_health


class DatasourceAndPITTests(unittest.TestCase):
    def test_file_lock_reentrant_and_concurrent_append(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "concurrent.jsonl"
            # Same-thread nested lock must not deadlock (RLock)
            with datasource.file_lock(target):
                with datasource.file_lock(target):
                    target.write_text("", encoding="utf-8")

            errors = []

            def worker(idx):
                try:
                    for j in range(10):
                        datasource.append_jsonl(target, {"thread": idx, "seq": j})
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
                self.assertFalse(t.is_alive(), "file_lock thread deadlocked")

            self.assertEqual(errors, [])
            lines = [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(lines), 60)

    def test_rewrite_with_the_same_mtime_is_not_served_from_cache(self):
        from agent.tools import backtest, featurelib, reconcile
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"FK_DATA_DIR": tmp}):
            path = Path(tmp) / "events_sample.json"
            keys = (backtest._dataset_fingerprint, featurelib._dataset_key, reconcile._state_key)
            seen = []
            for content in ("[]", "[1]"):
                path.write_text(content, encoding="utf-8")
                os.utime(path, ns=(10**18, 10**18))
                seen.append([datasource._load_json(path)] + [key() for key in keys])
            # Same size and mtime, but atomically replaced: only the inode differs.
            tmp_path = Path(tmp) / "next"
            tmp_path.write_text("[2]", encoding="utf-8")
            os.utime(tmp_path, ns=(10**18, 10**18))
            os.replace(tmp_path, path)
            seen.append([datasource._load_json(path)] + [key() for key in keys])
        self.assertEqual([s[0] for s in seen], [[], [1], [2]])
        for values in list(zip(*seen))[1:]:
            self.assertEqual(len(set(values)), 3)

    def test_distribution_uses_only_effective_snapshots(self):
        events = [dict(uid=u, ts=800, recorded_at=800, type="login",
                       ip="203.0.113.1", device_id="d") for u in ("a", "b")]
        versions = [dict(version=i, effective_from=t, values={},
                         baseline_snapshot={"event_count": {"p50": n}})
                    for i, t, n in [(1, 900, 1), (2, 1100, 10)]]
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"FK_DATA_DIR": tmp}):
            os.environ.pop("FK_AUTH_CONFIG", None)
            for name, rows in [("events_sample", events), ("thresholds", versions), ("blacklist", [])]:
                (Path(tmp) / (name + ".json")).write_text(json.dumps(rows), encoding="utf-8")
            datasource.invalidate_cache()
            self.addCleanup(datasource.invalidate_cache)
            for cutoff, version, level in [(899, None, "ok"), (900, 1, "ok"),
                                           (1000, 1, "ok"), (1100, 2, "warn"), (None, 2, "warn")]:
                with self.subTest(cutoff=cutoff):
                    report = feature_health.feature_health_check(as_of_ts=cutoff)
                    shift = report["checks"]["distribution_shift"]
                    self.assertEqual(shift["snapshot_version"], version)
                    self.assertEqual(shift["level"], level)

    def test_feature_health_check_respects_as_of_ts_no_future_leak(self):
        cutoff = 1_700_000_000.0
        events = [
            {
                "event_id": "past-1",
                "uid": "u_past",
                "type": "login",
                "ts": cutoff - 60,
                "recorded_at": cutoff - 55,
                "ip": "203.0.113.1",
                "device_id": "d1",
            },
            # Future occurred_at with unknown enum & negative amount: must be excluded
            {
                "event_id": "future-1",
                "uid": "u_future",
                "type": "unknown_future_type",
                "ts": cutoff + 60,
                "recorded_at": cutoff + 60,
                "amount": -50,
                "ip": "203.0.113.2",
                "device_id": "d2",
            },
            # Past occurred_at but late-recorded after as_of_ts: must be excluded
            {
                "event_id": "late-1",
                "uid": "u_late",
                "type": "order",
                "ts": cutoff - 30,
                "recorded_at": cutoff + 10,
                "amount": -999,
                "ip": "203.0.113.3",
                "device_id": "d3",
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            (data_dir / "events_sample.json").write_text(json.dumps(events), encoding="utf-8")
            (data_dir / "blacklist.json").write_text("[]", encoding="utf-8")
            (data_dir / "thresholds.json").write_text("{}", encoding="utf-8")
            with mock.patch.dict(os.environ, {"FK_DATA_DIR": str(data_dir)}, clear=False):
                os.environ.pop("FK_AUTH_CONFIG", None)
                datasource.invalidate_cache()
                report = feature_health.feature_health_check(as_of_ts=cutoff)

        self.assertEqual(report["accounts_checked"], 1)
        self.assertEqual(report["checks"]["enum_drift"]["level"], "ok")
        self.assertEqual(report["checks"]["enum_drift"]["unknown_types"], [])
        self.assertEqual(report["checks"]["value_range"]["level"], "ok")
        self.assertEqual(report["checks"]["freshness"]["last_event_ts"], cutoff - 60)


if __name__ == "__main__":
    unittest.main()
