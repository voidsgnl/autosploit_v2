"""Integration tests for the AutoSploit v2 pipeline with mocked scanners and clients."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from autosploit import parse_args, run_pipeline


SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.20.0.10" addrtype="ipv4"/>
    <hostnames><hostname name="app.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.4.49">
          <cpe>cpe:/a:apache:http_server:2.4.49</cpe>
        </service>
        <script id="http-title" output="Internal Portal"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class PipelineIntegrationTests(unittest.TestCase):
    def test_end_to_end_pipeline_with_fallback_and_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            modules_file = tmp_path / "modules.txt"
            modules_file.write_text("exploit/multi/http/apache_normalize_path_rce\n", encoding="utf-8")

            args = parse_args([
                "-t", "10.20.0.10", "--workspace", "lab_test",
                "--report-dir", str(tmp_path / "reports"),
                "--modules-file", str(modules_file), "--dry-run", "-y",
            ])

            def fake_run(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=SAMPLE_NMAP_XML, stderr="")

            with patch("scanner.nmap_runner.IterativeNmapScanner._default_run", side_effect=fake_run):
                with patch("autosploit.discover_msf_module_metadata", return_value={}):
                    rc = run_pipeline(args)

            self.assertEqual(rc, 0)
            reports = list((tmp_path / "reports").glob("report_*.json"))
            self.assertEqual(len(reports), 1)
            content = reports[0].read_text(encoding="utf-8")
            self.assertIn("10.20.0.10", content)
            self.assertIn("apache_normalize_path_rce", content)
            pdf_reports = list((tmp_path / "reports").glob("report_*.pdf"))
            self.assertEqual(len(pdf_reports), 1)
            self.assertTrue(pdf_reports[0].read_bytes().startswith(b"%PDF-"))

    def test_online_host_without_open_selected_ports_skips_msf_work(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            closed_port_xml = '''<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="4280"><state state="closed"/></port></ports></host></nmaprun>'''
            args = parse_args([
                "-t", "127.0.0.1", "-p", "4280", "--report-dir",
                str(tmp_path / "reports"), "-y",
            ])

            def fake_run(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=closed_port_xml, stderr="")

            output = StringIO()
            with patch("scanner.nmap_runner.IterativeNmapScanner._default_run", side_effect=fake_run):
                with patch("autosploit._load_modules") as load_modules:
                    with redirect_stdout(output):
                        rc = run_pipeline(args)

            self.assertEqual(rc, 0)
            load_modules.assert_not_called()
            self.assertIn("Nmap reached 1 host(s), but found no open ports in requested ports 4280", output.getvalue())
            self.assertIn("4280/tcp", output.getvalue())
            report = next((tmp_path / "reports").glob("report_*.json"))
            self.assertIn('"reachability": "up"', report.read_text(encoding="utf-8"))

    def test_ubuntu_cpe_cve_is_reported_at_host_os_not_service_port(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            modules_file = tmp_path / "modules.txt"
            modules_file.write_text("exploit/linux/does_not_match\n", encoding="utf-8")
            os_cpe = "cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:*:*:*:*"
            xml = f"""<nmaprun><host><status state="up"/>
              <address addr="127.0.0.1" addrtype="ipv4"/>
              <os><osmatch name="Linux" accuracy="97"><osclass type="general purpose"
                vendor="Linux" osfamily="Linux" accuracy="94" arch="x86_64">
                <cpe>{os_cpe}</cpe>
              </osclass></osmatch></os>
              <ports>
                <port protocol="tcp" portid="22"><state state="open"/>
                  <service name="ssh" product="OpenSSH" version="8.2p1 Ubuntu 4ubuntu0.13"
                    extrainfo="Ubuntu Linux"/>
                </port>
                <port protocol="tcp" portid="3306"><state state="open"/>
                  <service name="mysql" product="MySQL" version="8.0.42-0ubuntu0.20.04.1"/>
                </port>
              </ports></host></nmaprun>"""
            cve_id = "CVE-2021-99999"
            local_cve_id = "CVE-2022-12345"
            nvd_record = {
                cve_id: {
                    "cve_id": cve_id,
                    "description": "Test OS vulnerability",
                    "cpes": [os_cpe],
                    "version_ranges": [],
                }
            }
            args = parse_args([
                "-t", "127.0.0.1", "--report-dir", str(tmp_path / "reports"),
                "--modules-file", str(modules_file), "--dry-run", "-y",
            ])

            def fake_run(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=xml, stderr="")

            with patch("scanner.nmap_runner.IterativeNmapScanner._default_run", side_effect=fake_run):
                with patch("autosploit.NvdClient.get_cves_for_cpe", return_value=nvd_record):
                    with patch(
                        "autosploit.CveBinToolClient.local_database_ready",
                        return_value=True,
                    ):
                        with patch(
                            "autosploit.CveBinToolClient.lookup_components",
                            return_value=[{
                                "vendor": "canonical",
                                "product": "ubuntu_linux",
                                "version": "20.04",
                                "cve_id": local_cve_id,
                                "severity": "HIGH",
                                "score": "8.1",
                                "source": "REDHAT",
                                "description": "Additional local database CVE",
                            }],
                        ):
                            with patch("autosploit.discover_msf_module_metadata", return_value={}):
                                with patch(
                                    "autosploit.MetasploitRunner.search_exploit_modules",
                                    return_value=([], {}, "", 0),
                                ):
                                    rc = run_pipeline(args)

            self.assertEqual(rc, 0)
            report_path = next((tmp_path / "reports").glob("report_*.json"))
            report = json.loads(report_path.read_text(encoding="utf-8"))
            target = report["targets"]["127.0.0.1"]
            self.assertEqual(target["os_name"], "Ubuntu Linux")
            self.assertEqual(target["os_version"], "20.04")
            coverage = {
                item["check"]: item["status"]
                for item in report["scan_coverage"]["checks"]
            }
            self.assertEqual(coverage["targeted_nse_vulnerability_checks"], "not_run")
            self.assertEqual(coverage["metasploit_check"], "not_applicable")
            self.assertEqual(coverage["cve_bin_tool_local_enrichment"], "completed")
            inventory_item = next(
                item for item in report["cve_inventory"]
                if item["cve_id"] == cve_id
            )
            self.assertEqual(inventory_item["affected_os_hosts"], ["127.0.0.1:os"])
            self.assertEqual(inventory_item["affected_services_observed"], [])
            finding = next(
                item for item in report["vulnerability_findings"]
                if item["cve_id"] == cve_id
            )
            self.assertEqual(finding["target"], "127.0.0.1:os")
            local_inventory_item = next(
                item for item in report["cve_inventory"]
                if item["cve_id"] == local_cve_id
            )
            self.assertFalse(local_inventory_item["nvd_record_found"])
            self.assertTrue(local_inventory_item["cve_bin_tool_record_found"])
            self.assertEqual(
                local_inventory_item["affected_os_hosts"],
                ["127.0.0.1:os"],
            )
            self.assertEqual(
                report["cve_bin_tool_findings"][0]["source"],
                "REDHAT",
            )


if __name__ == "__main__":
    unittest.main()
