"""Evidence-based fallback analyzer when native Metasploit check is unavailable or ambiguous."""

from __future__ import annotations

import re
from typing import Any

from core.models import (
    CandidateModule,
    HostTarget,
    PortService,
    VerificationVerdict,
    VerdictStatus,
)
from scanner.matcher import assess_cve_applicability


class FallbackEvidenceAnalyzer:
    """Evaluates local NSE/banner clues and NVD data into a verdict."""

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

        directly_reported_vulnerable: list[str] = []

        if candidate.matched_cves:
            for cve in candidate.matched_cves:
                nvd_rec = nvd_map.get(cve)
                if nvd_rec:
                    desc = str(nvd_rec.get("description") or "").strip()
                    if desc:
                        evidence.append(f"NVD {cve}: {desc[:180]}")
                    applicability = (
                        assess_cve_applicability(service, nvd_rec)
                        if service is not None
                        else {"status": "unknown", "evidence": []}
                    )
                    evidence.extend(
                        f"CVE applicability {cve}: {item}"
                        for item in applicability.get("evidence", [])
                    )

        if service and service.nse_scripts:
            for script_name, output in service.nse_scripts.items():
                text = str(output or "")
                if re.search(r"\b(?:state\s*:\s*vulnerable|vulnerable\s*:\s*(?:yes|true))\b", text, re.IGNORECASE):
                    directly_reported_vulnerable.append(script_name)
            script_names = ", ".join(sorted(service.nse_scripts.keys()))
            evidence.append(f"NSE scripts observed on {service.port}/{service.protocol}: {script_names}")
        if directly_reported_vulnerable:
            evidence.append(
                "Targeted Nmap script explicitly reported vulnerable: "
                + ", ".join(sorted(directly_reported_vulnerable))
            )

        if candidate.prerequisites:
            evidence.extend(f"Prerequisite note: {p}" for p in candidate.prerequisites)

        # Product/version matching identifies exposure candidates, not vulnerability
        # state. Only an explicit targeted check can elevate fallback analysis.
        if directly_reported_vulnerable:
            return VerificationVerdict(
                candidate=candidate,
                status=VerdictStatus.LIKELY_VULNERABLE,
                method="fallback_evidence",
                confidence="medium",
                summary="A targeted Nmap check reported vulnerability; verify before any exploit action",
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
