"""Tests for CLI port validation and Nmap discovery port selection."""

from __future__ import annotations

import subprocess
import unittest

from autosploit import _compact_runtime_message, parse_args, validate_port_spec
from scanner.nmap_runner import IterativeNmapScanner, parse_nmap_xml, targets_from_report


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
                 osgen="5.X" accuracy="94" arch="x86_64">
          <cpe>cpe:2.3:o:canonical:ubuntu_linux:20.04:*</cpe>
        </osclass>
      </osmatch>
    </os>
    <ports/>
  </host>
</nmaprun>"""
        target = parse_nmap_xml(xml)["192.0.2.90"]
        self.assertEqual(target.architecture, "x86_64")
        self.assertEqual(target.architecture_accuracy, 94)
        self.assertIn(
            "cpe:2.3:o:canonical:ubuntu_linux:20.04:*",
            target.os_cpes,
        )
        self.assertEqual(target.os_version, "20.04")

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

    def test_os_fingerprint_is_restored_from_report(self) -> None:
        targets = targets_from_report({
            "targets": {
                "192.0.2.95": {
                    "ip": "192.0.2.95",
                    "os_name": "Ubuntu Linux",
                    "os_version": "20.04",
                    "os_cpes": [
                        "cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:*:*:*:*"
                    ],
                    "ports": {},
                }
            }
        })

        target = targets["192.0.2.95"]
        self.assertEqual(target.os_name, "Ubuntu Linux")
        self.assertEqual(target.os_version, "20.04")
        self.assertEqual(
            target.os_cpes,
            ["cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:*:*:*:*"],
        )


class PortArgumentTests(unittest.TestCase):
    def test_runtime_progress_uses_short_status_messages(self) -> None:
        self.assertEqual(
            _compact_runtime_message(
                "[Nmap pass] Clue follow-up 192.0.2.1:443 took 13.8s."
            ),
            "Follow-up: 13.8s",
        )
        self.assertEqual(
            _compact_runtime_message(
                "[2/4] Deep-probing 192.0.2.1 on open ports (80,443,3306)..."
            ),
            "Probing 192.0.2.1 (3 port(s))",
        )
        warning = "[!] Nmap scan timed out; results are incomplete."
        self.assertEqual(_compact_runtime_message(warning), warning)

    def test_cli_accepts_port_list_and_range(self) -> None:
        args = parse_args(["-t", "127.0.0.1", "-p", "22,80,443,8000-8100"])
        self.assertEqual(args.ports, "22,80,443,8000-8100")

    def test_cli_defaults_to_existing_top_1000_scope(self) -> None:
        args = parse_args(["-t", "127.0.0.1"])
        self.assertIsNone(args.ports)
        self.assertTrue(args.os_detection)

    def test_cli_can_opt_in_to_nmap_os_detection(self) -> None:
        args = parse_args(["-t", "127.0.0.1", "--os-detection"])
        self.assertTrue(args.os_detection)

    def test_cli_can_skip_nmap_os_detection(self) -> None:
        args = parse_args(["-t", "127.0.0.1", "--no-os-detection"])
        self.assertFalse(args.os_detection)

    def test_cli_configures_local_cve_bin_tool_enrichment(self) -> None:
        args = parse_args([
            "-t", "127.0.0.1",
            "--use-cve-bin-tool",
            "--cve-bin-tool-path", "/opt/cve-bin-tool",
        ])
        self.assertTrue(args.use_cve_bin_tool)
        self.assertEqual(args.cve_bin_tool_path, "/opt/cve-bin-tool")

    def test_short_aliases_cover_cli_options(self) -> None:
        args = parse_args([
            "-t", "127.0.0.1",
            "-T", "targets.txt",
            "-m", "64",
            "-p", "22,80",
            "-P", "quick",
            "-B", "10",
            "-R", "report.json",
            "-V",
            "-N",
            "-u",
            "-A",
            "-H",
            "-U", "https://127.0.0.1/",
            "-Z", "zap-baseline.py",
            "-G", "gvm-cli",
            "-F", "modules.txt",
            "-M", "msfconsole",
            "-r",
            "-s",
            "-w", "workspace",
            "-L", "192.0.2.2",
            "-l", "4444",
            "-o", "LHOST=192.0.2.2",
            "-q", "exploit/example:TARGETURI=/",
            "-X",
            "-c", "3",
            "-S", "42",
            "-d",
            "-e",
            "-v",
            "-y",
            "-D", "reports",
            "-C", "config.json",
            "-n",
        ])

        self.assertEqual(args.target, ["127.0.0.1"])
        self.assertEqual(args.targets_file, "targets.txt")
        self.assertEqual(args.max_hosts, 64)
        self.assertEqual(args.ports, "22,80")
        self.assertEqual(args.scan_profile, "quick")
        self.assertEqual(args.time_budget, 10)
        self.assertEqual(args.resume_report, "report.json")
        self.assertTrue(args.vuln_checks)
        self.assertFalse(args.os_detection)
        self.assertTrue(args.udp_scan)
        self.assertTrue(args.aggressive_scan)
        self.assertTrue(args.http_sampling)
        self.assertEqual(args.origin_url, "https://127.0.0.1/")
        self.assertEqual(args.zap_path, "zap-baseline.py")
        self.assertEqual(args.greenbone_path, "gvm-cli")
        self.assertEqual(args.modules_file, "modules.txt")
        self.assertEqual(args.msf_path, "msfconsole")
        self.assertTrue(args.ruby_exec)
        self.assertTrue(args.sudo)
        self.assertEqual(args.workspace, "workspace")
        self.assertEqual(args.lhost, "192.0.2.2")
        self.assertEqual(args.lport, 4444)
        self.assertEqual(args.msf_option, ["LHOST=192.0.2.2"])
        self.assertEqual(args.msf_module_option, ["exploit/example:TARGETURI=/"])
        self.assertTrue(args.msf_auxiliary_checks)
        self.assertEqual(args.max_candidates_per_port, 3)
        self.assertEqual(args.min_score, 42.0)
        self.assertTrue(args.dry_run)
        self.assertTrue(args.exploit)
        self.assertTrue(args.verify)
        self.assertTrue(args.yes)
        self.assertEqual(args.report_dir, "reports")
        self.assertEqual(args.config, "config.json")
        self.assertTrue(args.include_nvd)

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

    def test_deep_probe_is_capped_at_maximum_port_count(self) -> None:
        ports = "".join(
            f'<port protocol="tcp" portid="{port}"><state state="open"/>'
            f'<service name="unknown"/></port>'
            for port in range(1000, 1065)
        )
        discovery_xml = f'<nmaprun><host><status state="up"/><address addr="192.0.2.30" addrtype="ipv4"/><ports>{ports}</ports></host></nmaprun>'
        narrowed_xml = '<nmaprun><host><status state="up"/><address addr="192.0.2.30" addrtype="ipv4"/><ports/></host></nmaprun>'
        commands: list[list[str]] = []

        def fake_runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
            commands.append(cmd)
            xml = discovery_xml if len(commands) == 1 else narrowed_xml
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=xml, stderr="")

        scanner = IterativeNmapScanner(runner=fake_runner)
        scanner.run_pipeline(["192.0.2.30"])

        deep_command = next(cmd for cmd in commands if "-sV" in cmd)
        selected_ports = deep_command[deep_command.index("-p") + 1].split(",")
        self.assertEqual(len(selected_ports), 64)
        self.assertNotIn("--version-light", deep_command)
        self.assertIn("-O", deep_command)
        self.assertIn("--osscan-limit", deep_command)

    def test_os_detection_flags_are_omitted_when_disabled(self) -> None:
        discovery_xml = '''<nmaprun><host><status state="up"/><address addr="192.0.2.31" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd"/></port></ports></host></nmaprun>'''
        followup_xml = '''<nmaprun><host><status state="up"/><address addr="192.0.2.31" addrtype="ipv4"/><ports/></host></nmaprun>'''
        commands: list[list[str]] = []

        def fake_runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
            commands.append(cmd)
            xml = discovery_xml if len(commands) == 1 else followup_xml
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=xml, stderr="")

        scanner = IterativeNmapScanner(runner=fake_runner)
        scanner.run_pipeline(["192.0.2.31"], os_detection=False)
        deep_command = next(cmd for cmd in commands if "-sV" in cmd)
        self.assertNotIn("-O", deep_command)
        self.assertNotIn("--osscan-limit", deep_command)

    def test_requested_vulnerability_check_records_completed_status(self) -> None:
        xml = """<nmaprun><host><status state="up"/>
          <address addr="192.0.2.32" addrtype="ipv4"/>
          <ports><port protocol="tcp" portid="22"><state state="open"/>
            <service name="ssh" product="OpenSSH" version="9.0p1"/>
          </port></ports></host></nmaprun>"""

        def fake_runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=xml, stderr="")

        targets = IterativeNmapScanner(runner=fake_runner).run_pipeline(
            ["192.0.2.32"], vuln_checks=True,
        )
        service = targets["192.0.2.32"].ports["22/tcp"]
        statuses = [
            coverage["status"]
            for assessment in service.assessments
            for coverage in assessment.get("coverage", [])
            if coverage.get("check") == "targeted_nse_vulnerability_check"
        ]
        self.assertIn("completed", statuses)

    def test_requested_vulnerability_check_records_not_applicable(self) -> None:
        xml = """<nmaprun><host><status state="up"/>
          <address addr="192.0.2.33" addrtype="ipv4"/>
          <ports><port protocol="tcp" portid="3306"><state state="open"/>
            <service name="mysql" product="MySQL" version="8.0.42"/>
          </port></ports></host></nmaprun>"""

        def fake_runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=xml, stderr="")

        targets = IterativeNmapScanner(runner=fake_runner).run_pipeline(
            ["192.0.2.33"], vuln_checks=True,
        )
        service = targets["192.0.2.33"].ports["3306/tcp"]
        statuses = [
            coverage["status"]
            for assessment in service.assessments
            for coverage in assessment.get("coverage", [])
            if coverage.get("check") == "targeted_nse_vulnerability_check"
        ]
        self.assertEqual(statuses, ["not_applicable"])


if __name__ == "__main__":
    unittest.main()
