"""Regression tests for safe handling of runtime failures and user interruption."""

from __future__ import annotations

import subprocess
import unittest
from unittest.mock import patch

from autosploit import main
from scanner.nmap_runner import IterativeNmapScanner


class RuntimeResilienceTests(unittest.TestCase):
    def test_ctrl_c_returns_standard_interrupt_status(self) -> None:
        with patch("autosploit.run_pipeline", side_effect=KeyboardInterrupt), patch(
            "autosploit.console.print"
        ):
            self.assertEqual(main([]), 130)

    def test_unexpected_runtime_error_returns_clean_failure(self) -> None:
        with patch("autosploit.run_pipeline", side_effect=RuntimeError("simulated failure")), patch(
            "autosploit.console.print"
        ):
            self.assertEqual(main([]), 1)

    def test_nmap_launch_error_skips_pass(self) -> None:
        messages: list[str] = []

        def fail_to_launch(_cmd: list[str], _timeout: int) -> subprocess.CompletedProcess[str]:
            raise FileNotFoundError("nmap disappeared")

        scanner = IterativeNmapScanner(runner=fail_to_launch)
        output = scanner._run_xml(["127.0.0.1"], ["-sn"], messages.append)

        self.assertEqual(output, "")
        self.assertTrue(any("could not run" in message for message in messages))

    def test_malformed_nmap_xml_does_not_abort_pipeline(self) -> None:
        messages: list[str] = []

        def malformed_xml(_cmd: list[str], _timeout: int) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                args=["nmap"], returncode=0, stdout="<nmaprun><host>", stderr=""
            )

        scanner = IterativeNmapScanner(runner=malformed_xml)
        results = scanner.run_pipeline(["127.0.0.1"], on_progress=messages.append)

        self.assertEqual(results, {})
        self.assertTrue(any("invalid or incomplete XML" in message for message in messages))

    def test_valid_empty_discovery_marks_host_without_response(self) -> None:
        xml = '<?xml version="1.0"?><nmaprun></nmaprun>'

        def no_hosts(_cmd: list[str], _timeout: int) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args=["nmap"], returncode=0, stdout=xml, stderr="")

        scanner = IterativeNmapScanner(runner=no_hosts)
        messages: list[str] = []
        results = scanner.run_pipeline(["192.0.2.15"], on_progress=messages.append)

        self.assertEqual(results["192.0.2.15"].reachability, "no_response")
        self.assertTrue(any("Discovery completed in" in message for message in messages))
        self.assertTrue(any("Deep probing and follow-ups completed in" in message for message in messages))

    def test_down_host_is_reported_as_down(self) -> None:
        xml = '''<nmaprun><host><status state="down"/><address addr="192.0.2.16" addrtype="ipv4"/></host></nmaprun>'''

        def down_host(_cmd: list[str], _timeout: int) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args=["nmap"], returncode=0, stdout=xml, stderr="")

        scanner = IterativeNmapScanner(runner=down_host)
        results = scanner.run_pipeline(["192.0.2.16"])

        self.assertEqual(results["192.0.2.16"].reachability, "down")


if __name__ == "__main__":
    unittest.main()
