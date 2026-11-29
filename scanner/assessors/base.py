"""Shared contract for service-family follow-up selection."""

from __future__ import annotations

from typing import Protocol

from core.models import PortService


class ServiceAssessor(Protocol):
    def follow_up_scripts(self, service: PortService) -> list[str]: ...

    def vulnerability_scripts(self, service: PortService) -> list[str]: ...

    def assess(self, service: PortService): ...


class BaseAssessor:
    def vulnerability_scripts(self, service: PortService) -> list[str]:
        return []

    def assess(self, service: PortService):
        """Return normalized assessor output. Shared by the built-in assessors."""
        from core.models import AssessmentResult, CoverageRecord

        scripts = self.follow_up_scripts(service)
        options = [
            {
                "name": script,
                "purpose": f"Run the scoped {script} Nmap check",
                "information_gain": "high" if "vuln" in script else "medium",
                "cost": "medium",
                "intrusive": "vuln" in script,
            }
            for script in scripts
        ]
        coverage = [
            CoverageRecord(
                check=f"assessor_follow_up:{script}",
                status="not_run",
                source="nmap",
                target="",
                service=f"{service.port}/{service.protocol}",
                reason="Selected by the service assessor; execution is delegated to the shared Nmap pass.",
            )
            for script in scripts
        ]
        return AssessmentResult(coverage=coverage, follow_up_options=options)


def service_context(service: PortService) -> str:
    return (
        f"{service.service_name} {service.product} {service.extrainfo} "
        f"{' '.join(service.nse_scripts.values())}"
    ).lower()


def prioritize_assessment_checks(checks: list[str], remaining_seconds: float | None = None) -> list[str]:
    """Rank scoped checks by information value, severity, and execution cost."""
    severity = (
        "vuln", "enumeration", "enum", "smb", "ssh", "ssl",
        "http", "smtp", "mysql", "postgres", "redis",
    )
    priority: dict[str, int] = {}
    for check in checks:
        score = 0
        lower = check.lower()
        if "vuln" in lower:
            score += 50
        if any(token in lower for token in ("enum", "enumeration", "info", "protocol", "capabilities")):
            score += 20
        if "ssl" in lower:
            score += 15
        if lower.startswith("http"):
            score += 10
        if remaining_seconds is not None:
            if remaining_seconds < 60:
                if "vuln" in lower:
                    score += 30
                elif "enum" in lower or "enumeration" in lower:
                    score -= 10
            elif remaining_seconds < 300:
                if "vuln" in lower:
                    score += 15
        priority[check] = score
    return sorted(dict.fromkeys(checks), key=lambda check: (-priority[check], check))
