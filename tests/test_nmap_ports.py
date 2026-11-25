"""Tests for CLI port validation and Nmap discovery port selection."""

from __future__ import annotations

import subprocess
import unittest

from autosploit import parse_args, validate_port_spec
from scanner.nmap_runner import IterativeNmapScanner, parse_nmap_xml


EMPTY_NMAP_XML = '<?xml version="1.0"?><nmaprun></nmaprun>'


class NmapArchitectureTests(unittest.TestCase):
    def test_parses_os_class_architecture_and_confidence(self) -> None:
        xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.0.2.90" addrtype="ipv4"/>
    <os>
      <osmatch name="Linux 5.x" accuracy="97">
        <osclass type="general purpose" vendor="Linux" osfamily="Linux"
                 osgen="5.X" accuracy="94" arch="x86_64"/>
      </osmatch>
    </os>
    <ports/>
  </host>
</nmaprun>"""
        target = parse_nmap_xml(xml)["192.0.2.90"]
        self.assertEqual(target.architecture, "x86_64")
        self.assertEqual(target.architecture_accuracy, 94)

    def test_weak_architecture_evidence_is_retained_but_not_upgraded(self) -> None:
        xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.0.2.91" addrtype="ipv4"/>
    <os>
      <osmatch name="Linux" accuracy="80">
        <osclass type="general purpose" vendor="Linux" osfamily="Linux"
                 accuracy="55" arch="x86"/>
      </osmatch>
    </os>
    <ports/>
  </host>
</nmaprun>"""
        target = parse_nmap_xml(xml)["192.0.2.91"]
        self.assertEqual(target.architecture, "x86")
        self.assertEqual(target.architecture_accuracy, 55)


class PortArgumentTests(unittest.TestCase):
    def test_cli_accepts_port_list_and_range(self) -> None:
        args = parse_args(["-t", "127.0.0.1", "-p", "22,80,443,8000-8100"])
        self.assertEqual(args.ports, "22,80,443,8000-8100")

    def test_cli_defaults_to_existing_top_1000_scope(self) -> None:
        args = parse_args(["-t", "127.0.0.1"])
        self.assertIsNone(args.ports)

    def test_rejects_invalid_port_specifications(self) -> None:
        for value in ("0", "65536", "80,", ",80", "90-10", "abc", "80--90"):
            with self.subTest(value=value):
                with self.assertRaises(Exception):
                    validate_port_spec(value)


class NmapPortSelectionTests(unittest.TestCase):
    def _first_command(self, ports: str | None) -> list[str]:
        commands: list[list[str]] = []

        def fake_runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
            commands.append(cmd)
            return subprocess.CompletedProcess(
                args=cmd, returncode=0, stdout=EMPTY_NMAP_XML, stderr=""
            )

        scanner = IterativeNmapScanner(runner=fake_runner)
        scanner.run_pipeline(["127.0.0.1"], ports=ports)
        return commands[0]

    def test_custom_ports_reach_discovery_command(self) -> None:
        command = self._first_command("22,80,443,8000-8100")
        self.assertIn("-p", command)
        self.assertEqual(command[command.index("-p") + 1], "22,80,443,8000-8100")
        self.assertNotIn("--top-ports", command)

    def test_default_discovery_uses_top_1000(self) -> None:
        command = self._first_command(None)
        self.assertEqual(command[command.index("--top-ports") + 1], "1000")
        self.assertNotIn("-F", command)


if __name__ == "__main__":
    unittest.main()
