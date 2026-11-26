"""Integration tests for the AutoSploit v2 pipeline with mocked scanners and clients."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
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
                str(tmp_path / "reports"),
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


if __name__ == "__main__":
    unittest.main()
