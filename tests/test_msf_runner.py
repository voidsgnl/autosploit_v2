"""Tests for conservative Metasploit check output classification."""

from __future__ import annotations

import unittest

from core.models import VerdictStatus
from verifier.msf_runner import _classify_check_output


class MetasploitCheckClassificationTests(unittest.TestCase):
    def test_vulnerable_requires_explicit_positive_check_code(self) -> None:
        label, verdict, _ = _classify_check_output("The target is vulnerable", 0)
        self.assertEqual(label, "vulnerable")
        self.assertEqual(verdict, VerdictStatus.CONFIRMED_VULNERABLE)

    def test_safe_check_code_is_not_vulnerable(self) -> None:
        label, verdict, _ = _classify_check_output("CheckCode::Safe", 0)
        self.assertEqual(label, "safe")
        self.assertEqual(verdict, VerdictStatus.NOT_VULNERABLE)

    def test_appears_and_detected_are_not_definitive(self) -> None:
        for output, expected in (
            ("CheckCode::Appears", "appears"),
            ("CheckCode::Detected", "detected"),
        ):
            with self.subTest(output=output):
                label, verdict, _ = _classify_check_output(output, 0)
                self.assertEqual(label, expected)
                self.assertIsNone(verdict)

    def test_missing_check_result_is_inconclusive_not_unsupported_or_safe(self) -> None:
        label, verdict, _ = _classify_check_output("Module loaded", 0)
        self.assertEqual(label, "inconclusive")
        self.assertIsNone(verdict)

    def test_explicit_unsupported_check_is_distinguished(self) -> None:
        label, verdict, _ = _classify_check_output("This module does not support check", 0)
        self.assertEqual(label, "unsupported")
        self.assertIsNone(verdict)

    def test_option_validation_failure_is_not_a_safe_result(self) -> None:
        label, verdict, _ = _classify_check_output("OptionValidateError: missing required option", 1)
        self.assertEqual(label, "needs_config")
        self.assertIsNone(verdict)

    def test_nonzero_exit_without_verdict_is_error(self) -> None:
        label, verdict, _ = _classify_check_output("runtime exception", 1)
        self.assertEqual(label, "error")
        self.assertIsNone(verdict)


if __name__ == "__main__":
    unittest.main()
