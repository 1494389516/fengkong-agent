import unittest
from unittest.mock import patch

from agent.tools import charts, datasource


class EmptyChartTests(unittest.TestCase):
    def test_timeline_returns_not_found_without_matching_events(self):
        for events in ([], [{"uid": "other", "ts": 100, "type": "login"}]):
            with self.subTest(events=events), datasource.event_snapshot(events, "timeline"):
                self.assertEqual(charts.chart_account_timeline("u1"),
                                 {"uid": "u1", "found": False})

    def test_empty_cohort_skips_rendering(self):
        with datasource.event_snapshot([], "cohort"), patch.object(charts.plt, "subplots") as plot:
            result = charts.chart_cohort_features()
        plot.assert_not_called()
        self.assertEqual(result["accounts"], 0)
        self.assertEqual(result["features"], [])
        self.assertTrue(result["nothing_to_plot"])
        self.assertNotIn("chart_path", result)
