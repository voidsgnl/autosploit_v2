"""Tests for roadmap assessor, HTTP, and specialist-adapter behavior."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.models import PortService, ServiceFamily
from scanner.assessors.base import prioritize_assessment_checks
from scanner.assessors.web import sample_http_behavior
from scanner.integrations import GreenboneAdapter, ZapAdapter
from core.targets import TargetInputError, validate_origin_url


class _HTTPResponse:
    def __init__(self, status: int, headers: dict[str, str], body: str, url: str) -> None:
        self.status = status
        self.headers = headers
        self._body = body.encode()
        self.url = url

    def read(self, _limit: int = -1) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class AssessorRoadmapTests(unittest.TestCase):
    def test_priority_prefers_vulnerability_checks_and_cost(self) -> None:
        checks = ["http-methods", "smb-vuln-ms17-010", "ssh2-enum-algos"]
        ranked = prioritize_assessment_checks(checks)
        self.assertEqual(ranked[0], "smb-vuln-ms17-010")

    def test_http_sampling_records_status_and_visibility(self) -> None:
        service = PortService(
            port=443,
            protocol="tcp",
            state="open",
            service_name="https",
            family=ServiceFamily.WEB,
        )

        class _Opener:
            def open(self, _request, timeout=None):
                return _HTTPResponse(
                    429,
                    {"server": "Cloudflare", "retry-after": "30"},
                    "Too Many Requests",
                    "https://192.0.2.10:443/",
                )

        with patch("scanner.assessors.web.urllib.request.build_opener", return_value=_Opener()):
            result = sample_http_behavior("192.0.2.10", service)

        self.assertTrue(result.findings)
        self.assertTrue(any(item.status == "incomplete" for item in result.coverage))
        self.assertTrue(any(clue.kind == "visibility_constraint" for clue in result.evidence))

    def test_zap_adapter_records_missing_runtime(self) -> None:
        result = ZapAdapter("/definitely/missing/zap-baseline.py").passive_baseline(
            "http://192.0.2.10/",
            Path(tempfile.gettempdir()),
        )
        self.assertTrue(result.coverage)
        self.assertEqual(result.coverage[0].status, "blocked")

    def test_greenbone_adapter_records_help_result(self) -> None:
        with tempfile.NamedTemporaryFile() as executable:
            completed = subprocess.CompletedProcess(executable.name, 0, "", "")
            adapter = GreenboneAdapter(executable.name, runner=lambda _cmd, _timeout: completed)
            result = adapter.availability("192.0.2.10")
        self.assertTrue(result.coverage)
        self.assertEqual(result.coverage[0].status, "completed")

    def test_origin_url_must_match_authorized_target(self) -> None:
        self.assertEqual(
            validate_origin_url("https://192.0.2.10:8443/", ["192.0.2.10"]),
            "https://192.0.2.10:8443/",
        )
        with self.assertRaises(TargetInputError):
            validate_origin_url("https://198.51.100.10/", ["192.0.2.10"])

    def test_zap_report_alerts_are_structured(self) -> None:
        def run_zap(cmd: list[str], _timeout: int) -> subprocess.CompletedProcess[str]:
            report_path = Path(cmd[cmd.index("-J") + 1])
            report_path.write_text(
                '{"site":[{"alerts":[{"name":"Missing CSP","riskdesc":"Medium (Medium)","instances":[{},{}]}]}]}',
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with tempfile.NamedTemporaryFile() as executable:
            with tempfile.TemporaryDirectory() as tmpdir:
                result = ZapAdapter(executable.name, runner=run_zap).passive_baseline(
                    "https://192.0.2.10/",
                    Path(tmpdir),
                )
        self.assertTrue(result.coverage)
        self.assertTrue(any("Missing CSP" in item for item in result.findings[0].evidence))


if __name__ == "__main__":
    unittest.main()
