"""Unit tests for FallbackEvidenceAnalyzer verdict classification."""

from __future__ import annotations

import unittest

from core.models import CandidateModule, HostTarget, ServiceFamily, VerdictStatus
from verifier.fallback_analyzer import FallbackEvidenceAnalyzer


class FallbackAnalyzerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.analyzer = FallbackEvidenceAnalyzer()

    def test_cve_and_nvd_description_alone_remain_inconclusive(self) -> None:
        target = HostTarget(ip="10.0.0.12")
        svc = target.get_or_create_port(445, "tcp")
        svc.service_name = "microsoft-ds"
        svc.product = "Samba"
        svc.family = ServiceFamily.SMB
        svc.nse_scripts["smb-os-discovery"] = "OS: Windows Server"

        cand = CandidateModule(
            module="exploit/windows/smb/ms17_010_eternalblue",
            target_ip="10.0.0.12",
            port=445,
            score=65.0,
            matched_cves=["CVE-2017-0144"],
            reasons=["CVE match: CVE-2017-0144"],
        )
        nvd = {
            "CVE-2017-0144": {
                "description": "SMBv1 remote code execution vulnerability.",
                "version_ranges": [{"versionEndExcluding": "10.0"}],
            }
        }

        verdict = self.analyzer.analyze(cand, target=target, service=svc, nvd_by_cve=nvd)
        self.assertEqual(verdict.status, VerdictStatus.INCONCLUSIVE)
        self.assertEqual(verdict.method, "fallback_evidence")
        self.assertEqual(verdict.confidence, "low")

    def test_explicit_targeted_nse_vulnerable_result_is_likely(self) -> None:
        target = HostTarget(ip="10.0.0.12")
        svc = target.get_or_create_port(445, "tcp")
        svc.service_name = "microsoft-ds"
        svc.product = "Samba"
        svc.family = ServiceFamily.SMB
        svc.nse_scripts["smb-vuln-ms17-010"] = "State: VULNERABLE"
        cand = CandidateModule(
            module="exploit/windows/smb/ms17_010_eternalblue",
            target_ip="10.0.0.12",
            port=445,
            matched_cves=["CVE-2017-0144"],
        )
        verdict = self.analyzer.analyze(cand, target=target, service=svc)
        self.assertEqual(verdict.status, VerdictStatus.LIKELY_VULNERABLE)
        self.assertEqual(verdict.confidence, "medium")

    def test_inconclusive_without_cve_evidence(self) -> None:
        cand = CandidateModule(
            module="exploit/multi/http/generic_rce",
            target_ip="10.0.0.13",
            port=80,
            score=25.0,
            matched_cves=[],
            reasons=["Product/CPE aligned with 'nginx'"],
        )

        verdict = self.analyzer.analyze(cand)
        self.assertEqual(verdict.status, VerdictStatus.INCONCLUSIVE)
        self.assertEqual(verdict.confidence, "low")


if __name__ == "__main__":
    unittest.main()
