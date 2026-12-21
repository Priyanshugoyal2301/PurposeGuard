import unittest

from purposeguard.split_guard import check_split


def case(name, split):
    return dict(case_id=name, family=f"family-{name}", ancestry=f"source-{name}",
                trace_template=f"shape-{name}", split=split)


class SplitGuardTests(unittest.TestCase):
    def setUp(self):
        self.cases = [case("dev", "development"), case("a", "holdout"), case("b", "holdout")]

    def test_split_isolation_summary(self):
        self.assertEqual(check_split(self.cases)["families"], {"development": 1, "holdout": 2})

    def test_each_group_dimension_cannot_cross(self):
        for group in ("family", "ancestry", "trace_template"):
            with self.subTest(group=group):
                altered = [dict(row) for row in self.cases]
                altered[1][group] = altered[0][group]
                with self.assertRaisesRegex(ValueError, "appears in both splits"):
                    check_split(altered)

    def test_matched_templates_stay_within_holdout(self):
        second = dict(self.cases[1], case_id="matched")
        self.assertEqual(check_split(self.cases + [second])["cases"]["holdout"], 3)

    def test_duplicate_label_field_or_single_holdout_family_rejected(self):
        for data in (self.cases + [self.cases[0]], self.cases[:-1],
                     self.cases + [dict(case("c", "holdout"), expected="violation")]):
            with self.subTest(data=data):
                with self.assertRaises(ValueError):
                    check_split(data)
