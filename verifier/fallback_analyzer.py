"""Evidence-based fallback analyzer when native Metasploit check is unavailable or ambiguous."""

from __future__ import annotations

from typing import Any

from core.models import (
    CandidateModule,
    HostTarget,
    PortService,
    VerificationVerdict,
    VerdictStatus,
)


class FallbackEvidenceAnalyzer:
    """Evaluates local NSE/banner clues, Shodan indicators, and NVD data into a verdict."""

    def analyze(
        self,
        candidate: CandidateModule,
        target: HostTarget | None = None,
        service: PortService | None = None,
        nvd_by_cve: dict[str, dict[str, Any]] | None = None,
        reason_prefix: str = "MSF check unsupported/indeterminate",
    ) -> VerificationVerdict:
        evidence: list[str] = [reason_prefix]
        nvd_map = nvd_by_cve or {}

        if candidate.reasons:
            evidence.extend(candidate.reasons)

        has_direct_cve_evidence = False
        has_nvd_range_or_desc_support = False

        if candidate.matched_cves:
            has_direct_cve_evidence = True
            for cve in candidate.matched_cves:
                nvd_rec = nvd_map.get(cve)
                if nvd_rec:
                    desc = str(nvd_rec.get("description") or "").strip()
                    if desc:
                        has_nvd_range_or_desc_support = True
                        evidence.append(f"NVD {cve}: {desc[:180]}")
                    if nvd_rec.get("version_ranges"):
                        evidence.append(f"NVD {cve} defines affected CPE version ranges")

        if service and service.nse_scripts:
            script_names = ", ".join(sorted(service.nse_scripts.keys()))
            evidence.append(f"NSE scripts observed on {service.port}/{service.protocol}: {script_names}")

        if target and target.shodan_cves:
            overlap = [c for c in candidate.matched_cves if c in {x.upper() for x in target.shodan_cves}]
            if overlap:
                evidence.append(f"Shodan host record also flagged: {', '.join(overlap)}")

        if candidate.prerequisites:
            evidence.extend(f"Prerequisite note: {p}" for p in candidate.prerequisites)

        # Decision rules:
        # - Direct CVE match + NVD/service corroboration -> LIKELY_VULNERABLE (medium confidence)
        # - Strong product/version/CPE signal without direct CVE proof -> INCONCLUSIVE (low confidence)
        if has_direct_cve_evidence and (has_nvd_range_or_desc_support or candidate.score >= 40.0):
            return VerificationVerdict(
                candidate=candidate,
                status=VerdictStatus.LIKELY_VULNERABLE,
                method="fallback_evidence",
                confidence="medium",
                summary="Correlated CVE/NVD and service clues indicate likely vulnerability; verify before exploit",
                evidence=evidence,
            )

        return VerificationVerdict(
            candidate=candidate,
            status=VerdictStatus.INCONCLUSIVE,
            method="fallback_evidence",
            confidence="low",
            summary="Passive and metadata clues are insufficient to confirm vulnerability",
            evidence=evidence,
        )