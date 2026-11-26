"""Tests for conservative Metasploit check output classification."""

from __future__ import annotations

import unittest
import subprocess
from pathlib import Path
from unittest.mock import patch

from core.models import CandidateModule, VerdictStatus
from verifier.msf_runner import (
    _classify_check_output,
    _missing_required_options,
    _parse_required_options,
    MetasploitRunner,
)


class MetasploitCheckClassificationTests(unittest.TestCase):
    def test_preflight_timeout_explains_that_verification_was_skipped(self) -> None:
        with patch("verifier.msf_runner.shutil.which", return_value="/usr/bin/msfconsole"), patch(
            "verifier.msf_runner.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="msfconsole --version", timeout=30),
        ):
            ok, detail = MetasploitRunner(msf_path="msfconsole").preflight_check()

        self.assertFalse(ok)
        self.assertIn("did not respond within 30s", detail)
        self.assertIn("Metasploit checks were skipped", detail)

    def test_required_option_prompt_supplies_value_before_check(self) -> None:
        rc_contents = []
        def fake_runner(command, timeout):
            rc_contents.append(Path(command[-1]).read_text(encoding="utf-8"))
            output = (
                "Name         Current Setting  Required  Description\n"
                "----         ---------------  --------  -----------\n"
                "MAILTO                        yes       Recipient address\n"
                if len(rc_contents) == 1 else "CheckCode::Safe"
            )
            return subprocess.CompletedProcess(command, 0, output, "")

        prompts = []
        runner = MetasploitRunner(
            msf_path="msfconsole", runner=fake_runner,
            option_prompt=lambda candidate, required: prompts.append(required) or {"MAILTO": "analyst@example.test"},
        )
        verdict = runner.verify_candidate(CandidateModule(
            module="exploit/multi/http/example", target_ip="192.0.2.10", port=80,
        ))

        self.assertEqual(len(prompts), 1)
        self.assertIn(("MAILTO", "Recipient address"), prompts[0])
        self.assertIn('set "MAILTO" "analyst@example.test"', rc_contents[1])
        self.assertEqual(verdict.status, VerdictStatus.NOT_VULNERABLE)

    def test_auxiliary_probe_is_allowlisted_and_uses_fixed_safe_options(self) -> None:
        rc_contents = []
        def fake_runner(command, timeout):
            rc_contents.append(Path(command[-1]).read_text(encoding="utf-8"))
            return subprocess.CompletedProcess(command, 0, "probe done", "")

        runner = MetasploitRunner(msf_path="msfconsole", runner=fake_runner)
        output, code = runner.run_auxiliary_probe(
            "auxiliary/scanner/rdp/cve_2019_0708_bluekeep", "192.0.2.44", 3389,
        )
        self.assertEqual((output, code), ("probe done", 0))
        self.assertIn('set RHOSTS "192.0.2.44"', rc_contents[0])
        self.assertIn('set RPORT "3389"', rc_contents[0])
        self.assertIn('set ACTION "Scan"', rc_contents[0])
        self.assertIn("set THREADS 1", rc_contents[0])
        with self.assertRaises(ValueError):
            runner.run_auxiliary_probe("auxiliary/scanner/unknown", "192.0.2.44", 1)
        with self.assertRaises(ValueError):
            runner.run_auxiliary_probe(
                "auxiliary/scanner/rdp/cve_2019_0708_bluekeep", "192.0.2.44", 70000,
            )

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

    def test_required_options_are_parsed_from_show_options_table(self) -> None:
        output = """Name         Current Setting  Required  Description
----         ---------------  --------  -----------
RHOSTS       192.0.2.10       yes       Target address
RPORT        8080             yes       Target port
TARGETURI                     yes       Base path
VERBOSE      false            no        Verbose output
"""
        self.assertEqual(
            _parse_required_options(output),
            {"RHOSTS", "RPORT", "TARGETURI"},
        )

    def test_required_options_respect_existing_candidate_configuration(self) -> None:
        output = """Name         Current Setting  Required  Description
----         ---------------  --------  -----------
RHOSTS       192.0.2.10       yes       Target address
RPORT        8080             yes       Target port
TARGETURI                     yes       Base path
SSL                           no        Use SSL
"""
        self.assertEqual(
            _missing_required_options(output, {"TARGETURI": "/login"}),
            [],
        )
        self.assertEqual(
            _missing_required_options(output, {}),
            ["TARGETURI"],
        )

    def test_blank_required_option_value_is_treated_as_missing(self) -> None:
        output = """Name         Current Setting  Required  Description
----         ---------------  --------  -----------
API_TOKEN                     yes       API token
"""
        self.assertEqual(_missing_required_options(output, {"API_TOKEN": "  "}), ["API_TOKEN"])

    def test_unreadable_option_schema_is_not_treated_as_no_required_options(self) -> None:
        self.assertIsNone(_parse_required_options("Module loaded successfully"))
        self.assertIsNone(_missing_required_options("Module loaded successfully", {}))

    def test_runner_skips_check_when_required_option_is_missing(self) -> None:
        calls = []

        def fake_runner(command, timeout):
            calls.append(command)
            return __import__("subprocess").CompletedProcess(
                args=command,
                returncode=0,
                stdout="Name         Current Setting  Required  Description\n"
                       "----         ---------------  --------  -----------\n"
                       "API_TOKEN                     yes       API token\n",
                stderr="",
            )

        candidate = CandidateModule(
            module="exploit/multi/http/example",
            target_ip="192.0.2.10",
            port=80,
        )
        runner = MetasploitRunner(msf_path="msfconsole", runner=fake_runner)
        verdict = runner.verify_candidate(candidate)

        self.assertEqual(len(calls), 1)
        self.assertEqual(verdict.status, VerdictStatus.INCONCLUSIVE)
        self.assertEqual(verdict.method, "msf_option_validation")
        self.assertIn("API_TOKEN", verdict.summary)


if __name__ == "__main__":
    unittest.main()
