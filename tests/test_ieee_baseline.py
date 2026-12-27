"""The IEEE-CIS baseline may only use a card's past, and encodings come from training rows."""
import unittest

import numpy as np
import pandas as pd

from research import ieee_baseline as ib


def orders(*rows):
    table = pd.DataFrame(rows, columns=["TransactionDT", "card1", "TransactionAmt"])
    return table.assign(TransactionID=range(len(table)), isFraud=0, card2=1.0, addr1=np.nan, D1=0.0)


class IeeeBaselineTests(unittest.TestCase):
    rows = [(100, 7, 10.0), (200, 7, 30.0), (200, 7, 40.0), (100 + ib.DAY, 7, 20.0), (300 + ib.DAY, 8, 5.0)]

    def test_history_counts_only_strictly_earlier_transactions_of_the_same_card(self):
        table = ib.history(orders(*self.rows))
        self.assertEqual(table["card_before"].tolist(), [0, 1, 1, 3, 0])
        self.assertEqual(table["card_last_day"].tolist(), [0, 1, 1, 3, 0])
        np.testing.assert_array_equal(table["since_card"], [np.nan, 100, 100, ib.DAY - 100, np.nan])
        np.testing.assert_allclose(table["amount_ratio"], [np.nan, 3, 4, 0.75, np.nan])

    def test_last_day_count_drops_old_transactions_and_handles_busy_cards(self):
        busy = [(i, 7, 1.0) for i in range(1500)] + [(ib.DAY + 1490, 7, 1.0), (3 * ib.DAY, 7, 1.0)]
        table = ib.history(orders(*busy))
        self.assertEqual(table["card_before"].tolist()[-2:], [1500, 1501])
        self.assertEqual(table["card_last_day"].tolist()[-2:], [10, 0])
        self.assertEqual(table["card_last_day"].iloc[1499], 1499)

    def test_later_transactions_do_not_change_earlier_history(self):
        pd.testing.assert_frame_equal(ib.history(orders(*self.rows[:3])), ib.history(orders(*self.rows)).iloc[:3])

    def test_codes_are_counted_in_training_rows_and_missing_stays_missing(self):
        table = orders(*self.rows).assign(card2=[1.0, 1.0, np.nan, 1.0, 9.0], card4=["visa", "mc", "visa", "new", None])
        encoded = ib.encode(table, np.array([True, True, True, False, False]))
        np.testing.assert_array_equal(encoded["card2"], [2, 2, np.nan, 2, 0])
        np.testing.assert_array_equal(encoded["card4"], [2, 1, 2, 0, np.nan])
        self.assertEqual(encoded["TransactionAmt"].tolist(), [10, 30, 40, 20, 5])
        self.assertNotIn("isFraud", encoded)

    def test_missing_fields_do_not_merge_different_cards_into_one_client(self):
        table = orders((100, 7, 1.0), (200, 8, 1.0), (300, 7, 1.0)).assign(D1=np.nan)
        who = ib.client(table)
        self.assertFalse(who.isna().any())
        self.assertEqual(who[0], who[2])
        self.assertNotEqual(who[0], who[1])

    def test_explain_ranks_contributions_by_size(self):
        class Model:
            booster_ = property(lambda self: self)

            def predict(self, part, pred_contrib):
                return np.array([[0.1, -2.0, 1.0, 9.0]])
        part = pd.DataFrame([[0, 0, 0]], columns=["a", "b", "c"])
        self.assertEqual(ib.explain(Model(), part, top=2), [[("b", -2.0), ("c", 1.0)]])


if __name__ == "__main__":
    unittest.main()
