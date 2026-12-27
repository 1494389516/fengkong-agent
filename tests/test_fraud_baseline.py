"""The offline fraud baseline may only use what was known when each order was placed."""
import unittest

import numpy as np
import pandas as pd

from research import fraud_baseline as fb


def orders(*rows):
    table = pd.DataFrame(rows, columns=["user_id", "signup_time", "purchase_time", "device_id", "ip_address"])
    for column in ("signup_time", "purchase_time"):
        table[column] = pd.to_datetime(table[column])
    return table.assign(purchase_value=10, age=30, source="Ads", browser="Chrome", sex="M", country="x")


class FraudBaselineTests(unittest.TestCase):
    first = (1, "2015-01-01 00:00", "2015-01-02 00:00", "d", 1.0)
    second = (2, "2015-01-01 12:00", "2015-01-03 00:00", "d", 1.0)
    later = (3, "2015-01-02 12:00", "2015-01-04 00:00", "d", 2.0)

    def test_links_count_only_accounts_that_already_ordered(self):
        table = fb.features(orders(self.first, self.second, self.later))
        self.assertEqual(table["device_accounts"].tolist(), [1, 2, 3])
        self.assertEqual(table["device_orders"].tolist(), [0, 1, 2])
        self.assertEqual(table["ip_accounts"].tolist(), [1, 2, 1])
        np.testing.assert_array_equal(table["since_other_account"], [np.nan, 86400, 86400])
        self.assertEqual(table["signup_to_order"].tolist(), [86400, 129600, 129600])

    def test_later_orders_do_not_change_earlier_features(self):
        alone = fb.features(orders(self.first, self.second))
        future = (3, "2015-02-01 00:00", "2015-02-02 00:00", "d", 1.0)
        pd.testing.assert_frame_equal(alone, fb.features(orders(self.first, self.second, future)).iloc[:2])

    def test_category_counts_come_from_training_rows_only(self):
        table = orders(self.first, self.second, self.later)
        table["browser"] = ["Chrome", "Chrome", "Opera"]
        encoded = fb.encode(table, fb.features(table), np.array([True, True, False]))
        self.assertEqual(encoded["browser"].tolist(), [2, 2, 0])


if __name__ == "__main__":
    unittest.main()
