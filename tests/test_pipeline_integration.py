"""Integration tests for the AutoSploit v2 pipeline with mocked scanners and clients."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from autosploit import run_pipeline
from core.models import PipelineConfig
from ui.console import AnalystConsole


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

            config = PipelineConfig(
                workspace="lab_test",
                output_dir=str(tmp_path / "reports"),
                modules_file=str(modules_file),
                shodan_api_key="",
                nvd_api_key="",
                dry_run=True,
                non_interactive=True,
            )

            def fake_run(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=SAMPLE_NMAP_XML, stderr="")

            with patch("scanner.nmap_runner.IterativeNmapScanner._default_run", side_effect=fake_run):
                rc = run_pipeline(config, ["10.20.0.10"], console=AnalystConsole())

            self.assertEqual(rc, 0)
            reports = list((tmp_path / "reports").glob("report_*.json"))
            self.assertEqual(len(reports), 1)
            content = reports[0].read_text(encoding="utf-8")
            self.assertIn("10.20.0.10", content)
            self.assertIn("apache_normalize_path_rce", content)


if __name__ == "__main__":
    unittest.main()