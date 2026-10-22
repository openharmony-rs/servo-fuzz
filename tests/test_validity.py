import unittest

from servo_fuzz import validity


class ValidityTest(unittest.TestCase):
    def test_stats_extraction(self):
        log = 'noise\nservo-fuzz-stats {"attempts": {"A.x": 2}, "throws": {}, "members": {}}\nmore\n'
        self.assertEqual(validity._stats(log)["attempts"], {"A.x": 2})
        self.assertIsNone(validity._stats("nothing here"))

    def test_last_stats_wins(self):
        log = 'servo-fuzz-stats {"attempts": {"A.x": 1}}\nservo-fuzz-stats {"attempts": {"A.x": 9}}'
        self.assertEqual(validity._stats(log)["attempts"], {"A.x": 9})

    def test_report_aggregation(self):
        report = validity.Report()
        report.add(
            {
                "attempts": {"A.good": 3, "A.bad": 2, "A.null": 1},
                "throws": {"type_error": 2, "null_receiver": 1},
                "members": {
                    "A.bad": {"type_error": 2},
                    "A.null": {"null_receiver": 1},
                },
            }
        )
        report.add({"attempts": {"A.good": 1}, "throws": {}, "members": {}})
        self.assertEqual(report.lines(), 7)
        self.assertEqual(report.member_type_errors["A.bad"], 2)
        # A.good always succeeded, A.bad only ever threw a conversion error, A.null only a null receiver.
        self.assertEqual(report.reached(), {"A.good"})

    def test_format_runs(self):
        report = validity.Report()
        report.runs = 1
        report.add({"attempts": {"A.x": 1}, "throws": {"type_error": 1}, "members": {"A.x": {"type_error": 1}}})
        text = validity.format_report(report, {"A.x", "A.y"})
        self.assertIn("members reached: 0/2", text)
        self.assertIn("conversion TypeErrors: 1", text)


if __name__ == "__main__":
    unittest.main()
