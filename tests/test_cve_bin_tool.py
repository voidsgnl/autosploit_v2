"""Tests for the optional cve-bin-tool local database adapter."""

from __future__ import annotations

import csv
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from autosploit import main
from intel.cve_bin_tool import CveBinToolClient


class CveBinToolClientTests(unittest.TestCase):
    def test_lookup_uses_offline_database_and_filters_unrelated_rows(self) -> None:
        rows = [
            {
                "vendor": "canonical",
                "product": "ubuntu_linux",
                "version": "20.04",
                "cve_number": "CVE-2021-12345",
                "severity": "HIGH",
                "score": "8.1",
                "source": "REDHAT",
                "description": "A package vulnerability",
                "remarks": "Unexplored",
            },
            {
                "vendor": "other",
                "product": "wrong",
                "version": "1.0",
                "cve_number": "CVE-2021-12346",
            },
            {
                "vendor": "canonical",
                "product": "ubuntu_linux",
                "version": "20.04",
                "cve_number": "CVE-2021-12347",
                "remarks": "NotAffected",
            },
        ]
        commands: list[list[str]] = []

        def fake_run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
            commands.append(command)
            input_path = Path(command[command.index("--input-file") + 1])
            with input_path.open(encoding="utf-8", newline="") as csv_file:
                self.assertEqual(
                    list(csv.DictReader(csv_file)),
                    [{
                        "vendor": "canonical",
                        "product": "ubuntu_linux",
                        "version": "20.04",
                    }],
                )
            output_path = Path(command[command.index("--output-file") + 1])
            output_path.write_text(json.dumps(rows), encoding="utf-8")
            return subprocess.CompletedProcess(
                args=command, returncode=0, stdout="", stderr=""
            )

        client = CveBinToolClient()
        with patch("intel.cve_bin_tool.shutil.which", return_value="/usr/bin/cve-bin-tool"):
            with patch("intel.cve_bin_tool.subprocess.run", side_effect=fake_run):
                findings = client.lookup_components([
                    ("canonical", "ubuntu_linux", "20.04"),
                    ("canonical", "ubuntu_linux", "20.04"),
                ])

        self.assertIn("--offline", commands[0])
        self.assertEqual([item["cve_id"] for item in findings], ["CVE-2021-12345"])
        self.assertEqual(findings[0]["source"], "REDHAT")

    def test_update_refreshes_local_database(self) -> None:
        client = CveBinToolClient()
        with patch("intel.cve_bin_tool.shutil.which", return_value="/usr/bin/cve-bin-tool"):
            with patch(
                "intel.cve_bin_tool.subprocess.run",
                return_value=subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="updated", stderr=""
                ),
            ) as run:
                self.assertEqual(client.update_database(), "updated")

        command = run.call_args.args[0]
        self.assertEqual(command[1:], ["--update", "now", "--quiet"])

    def test_update_refuses_sudo_to_preserve_user_owned_cache(self) -> None:
        client = CveBinToolClient()
        with patch.dict("os.environ", {"SUDO_USER": "scanuser"}):
            with patch("intel.cve_bin_tool.os.geteuid", return_value=0):
                with patch("intel.cve_bin_tool.subprocess.run") as run:
                    with self.assertRaises(PermissionError):
                        client.update_database()
        run.assert_not_called()

    def test_update_cli_runs_without_a_scan_target(self) -> None:
        with patch(
            "autosploit.CveBinToolClient.update_database",
            return_value="updated",
        ) as update:
            self.assertEqual(main(["--update-cve-db"]), 0)
        update.assert_called_once()

    def test_root_scan_reuses_invoking_users_cve_bin_tool_cache(self) -> None:
        client = CveBinToolClient()
        with patch.dict(
            "os.environ",
            {"SUDO_USER": "scanuser", "XDG_CACHE_HOME": ""},
        ):
            with patch("intel.cve_bin_tool.os.geteuid", return_value=0):
                with patch(
                    "pwd.getpwnam",
                    return_value=SimpleNamespace(pw_dir="/home/scanuser"),
                ):
                    environment = client._environment()

        self.assertEqual(
            environment["XDG_CACHE_HOME"],
            "/home/scanuser/.cache",
        )

    def test_initialized_local_database_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_dir = Path(tmpdir) / "cve-bin-tool"
            cache_dir.mkdir()
            (cache_dir / "cve.db").write_bytes(b"database")
            with patch.dict(
                "os.environ",
                {"XDG_CACHE_HOME": tmpdir},
            ):
                self.assertTrue(CveBinToolClient().local_database_ready())

    def test_cli_is_found_next_to_the_active_python(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            python_path = Path(tmpdir) / "python"
            executable = Path(tmpdir) / "cve-bin-tool"
            python_path.touch()
            executable.touch()
            executable.chmod(0o755)
            with patch("intel.cve_bin_tool.shutil.which", return_value=None):
                with patch("intel.cve_bin_tool.sys.executable", str(python_path)):
                    self.assertEqual(
                        CveBinToolClient()._executable(),
                        str(executable),
                    )


if __name__ == "__main__":
    unittest.main()
