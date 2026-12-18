from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.release.create_security_report import main


class SecurityReportGeneratorTests(unittest.TestCase):
    def test_generates_commit_bound_report_with_test_summary_and_limits(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            test_log = root / "python-tests.log"
            test_log.write_text(
                "Ran 123 tests in 4.56s\nOK (skipped=7)\n",
                encoding="utf-8",
            )
            output = root / "report"
            env = {
                "GITHUB_SHA": "a" * 40,
                "GITHUB_REF": "refs/heads/test",
                "GITHUB_RUN_ID": "42",
                "GITHUB_RUN_ATTEMPT": "2",
                "GITHUB_REPOSITORY": "owner/repo",
                "SECURITY_UNIT_TEST_OUTCOME": "success",
                "SECURITY_CARGO_TEST_OUTCOME": "success",
                "SECURITY_PIP_AUDIT_OUTCOME": "success",
                "SECURITY_CARGO_AUDIT_OUTCOME": "success",
            }
            with patch.dict(os.environ, env, clear=False):
                with patch("sys.argv", ["create_security_report.py", "--test-log", str(test_log), "--out-dir", str(output)]):
                    self.assertEqual(main(), 0)

            report = json.loads((output / "security-test-report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["commit"], "a" * 40)
            self.assertEqual(report["workflow_run_id"], 42)
            self.assertEqual(report["checks"]["python_regression_suite"]["tests_run"], 123)
            self.assertEqual(report["checks"]["python_regression_suite"]["skipped"], 7)
            self.assertEqual(report["checks"]["python_regression_suite"]["outcome"], "success")
            self.assertTrue(any("not an independent security audit" in item for item in report["limitations"]))
            self.assertTrue((output / "security-test-report.md").is_file())

    def test_records_missing_test_summary_without_inventing_counts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            test_log = root / "python-tests.log"
            test_log.write_text("test process could not start\n", encoding="utf-8")
            output = root / "report"
            with patch.dict(os.environ, {"SECURITY_UNIT_TEST_OUTCOME": "failure"}, clear=False):
                with patch("sys.argv", ["create_security_report.py", "--test-log", str(test_log), "--out-dir", str(output)]):
                    self.assertEqual(main(), 0)

            report = json.loads((output / "security-test-report.json").read_text(encoding="utf-8"))
            tests = report["checks"]["python_regression_suite"]
            self.assertEqual(tests["outcome"], "failure")
            self.assertIsNone(tests["tests_run"])
            self.assertEqual(tests["skipped"], 0)
            self.assertEqual(tests["summary_parse"], "unavailable; test process may have stopped before unittest summary")


if __name__ == "__main__":
    unittest.main()
