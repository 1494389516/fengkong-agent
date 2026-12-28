"""Events may lack an IP or device ID; analysis tools must skip the gap, not fail or count it."""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agent import tools
from agent.tools import dataset, datasource, drift

ABSENT = ({}, {"ip": None, "device_id": None}, {"ip": "", "device_id": " "})


class MissingIdentifierTests(unittest.TestCase):
    def test_gaps_are_not_counted_as_values(self):
        for gap in ABSENT:
            with self.subTest(gap=gap):
                events = [{"uid": u, "type": "login", "ts": t, **gap} for t, u in enumerate("abc")]
                events.append({"uid": "a", "type": "login", "ts": 9, "ip": "1.1.1.1", "device_id": "d1"})
                row = next(r for r in drift._bucket_account_features(events) if r["uid"] == "a")
                self.assertEqual((row["event_count"], row["distinct_ip"], row["distinct_device"]), (2, 1, 1))
                with datasource.event_snapshot(events, "gaps"):
                    self.assertEqual(dataset._shared_device_accounts("a"), 1)
                    self.assertEqual(dataset._shared_device_accounts("b"), 0)

    def test_new_device_flag_does_not_cover_events_without_a_device(self):
        tools.ensure_loaded()
        acct = {"uid": "a", "registered_at": 0, "register_device": "home"}
        seen, blank = ({"uid": "a", "type": "login", "ts": 100, "device_id": "other"}, {"uid": "a", "type": "login", "ts": 200})
        for events, expected in (([seen], "近期事件全部来自非注册设备"), ([blank], None),
                                 ([seen, blank], "近期有设备号的事件(另有 1 条缺设备号)全部来自非注册设备")):
            with self.subTest(events=events), datasource.event_snapshot(events, "flag"), \
                    mock.patch("agent.tools.profile.load_accounts", return_value={"a": acct}):
                flags = tools._REGISTRY["account_profile"]["fn"](uid="a")["registration_flags"]
                self.assertEqual([f.split("(注册")[0] for f in flags], [expected] if expected else [])

    def test_tools_run_when_some_events_lack_both(self):
        tools.ensure_loaded()
        with tempfile.TemporaryDirectory() as tmp:
            data = shutil.copytree(Path(__file__).resolve().parents[1] / "data", Path(tmp) / "data")
            path = data / "events_sample.json"
            events = json.loads(path.read_text(encoding="utf-8"))
            last = max(e["ts"] for e in events)
            with mock.patch.dict(os.environ, {"FK_DATA_DIR": str(data), "FK_SCOPE_TENANT": "test"}):
                graylist = tools._REGISTRY["graylist_review"]["fn"]()
                for gap in ABSENT:
                    extra = [dict({k: v for k, v in e.items() if k not in ("ip", "device_id")}, ts=last + i + 1, **gap)
                             for i, e in enumerate(events) if e["uid"] in ("u_1001", "u_1002", "u_1003")]
                    path.write_text(json.dumps(events + extra), encoding="utf-8")
                    for name in ("feature_drift", "adversary_watch", "daily_brief", "graylist_metrics", "rule_mining"):
                        with self.subTest(name=name, gap=gap):
                            tools._REGISTRY[name]["fn"]()
                    with self.subTest(gap=gap):
                        gangs = tools._REGISTRY["adversary_watch"]["fn"]()["gang_growth"]
                        self.assertTrue(all(g["value"] and g["value"].strip() for g in gangs))
                        after = tools._REGISTRY["graylist_review"]["fn"]()
                        self.assertEqual([e["linked_accounts"] for e in after["entries"]],
                                         [e["linked_accounts"] for e in graylist["entries"]])
                        chart = tools._REGISTRY["chart_account_timeline"]["fn"](uid="u_1001")
                        self.assertTrue(Path(chart["chart_path"]).is_file())


if __name__ == "__main__":
    unittest.main()
