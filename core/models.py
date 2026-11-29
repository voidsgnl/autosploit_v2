"""Typed data models for the AutoSploit v2 analyst pipeline."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class ServiceFamily(str, Enum):
    WEB = "web"
    SSH = "ssh"
    SMB = "smb"
    DATABASE = "database"
    FTP = "ftp"
    MAIL = "mail"
    REMOTE_ACCESS = "remote_access"
    DNS = "dns"
    SNMP = "snmp"
    LDAP = "ldap"
    NTP = "ntp"
    OTHER = "other"


class VerdictStatus(str, Enum):
    CONFIRMED_VULNERABLE = "confirmed_vulnerable"
    LIKELY_VULNERABLE = "likely_vulnerable"
    INCONCLUSIVE = "inconclusive"
    NOT_VULNERABLE = "not_vulnerable"


class VerdictConfidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class Clue:
    """An extracted or enriched observation that narrows target/module selection."""

    source: str
    kind: str
    value: str
    confidence: float = 0.5
    metadata: dict[str, Any] = field(default_factory=dict)
    observed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    observation_type: str = "observed"


@dataclass
class CoverageRecord:
    """Outcome of an assessment check, including why it could not complete."""

    check: str
    status: str
    source: str = ""
    target: str = ""
    service: str = ""
    reason: str = ""
    recorded_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    duration_seconds: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return _jsonify(asdict(self))


@dataclass
class AssessmentFinding:
    """A normalized assessor finding distinct from a verification verdict."""

    title: str
    observed: bool
    severity: str = "unknown"
    evidence: list[str] = field(default_factory=list)
    source: str = "assessor"
    uncertainty: str = ""

    def to_dict(self) -> dict[str, Any]:
        return _jsonify(asdict(self))


@dataclass
class AssessmentResult:
    """Normalized output contract for service-family assessors."""

    findings: list[AssessmentFinding] = field(default_factory=list)
    evidence: list[Clue] = field(default_factory=list)
    coverage: list[CoverageRecord] = field(default_factory=list)
    follow_up_options: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "findings": [item.to_dict() for item in self.findings],
            "evidence": [_jsonify(item.__dict__) for item in self.evidence],
            "coverage": [item.to_dict() for item in self.coverage],
            "follow_up_options": [_jsonify(item) for item in self.follow_up_options],
        }


@dataclass
class PortService:
    """Represents a discovered port and evolving service intelligence."""

    port: int
    protocol: str = "tcp"
    state: str = "open"
    service_name: str = ""
    family: ServiceFamily = ServiceFamily.OTHER
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    cpe: list[str] = field(default_factory=list)
    nse_scripts: dict[str, str] = field(default_factory=dict)
    nse_cves: list[str] = field(default_factory=list)
    follow_up_ran: bool = False
    clues: list[Clue] = field(default_factory=list)
    assessments: list[dict[str, Any]] = field(default_factory=list)

    def add_clue(self, clue: Clue) -> None:
        for existing in self.clues:
            if (
                existing.source == clue.source
                and existing.kind == clue.kind
                and existing.value == clue.value
            ):
                if clue.confidence > existing.confidence:
                    existing.confidence = clue.confidence
                existing.metadata.update(clue.metadata)
                return
        self.clues.append(clue)


@dataclass
class HostTarget:
    """Consolidated intelligence profile for a single target host."""

    ip: str
    reachability: str = "unknown"
    hostname: str = ""
    os_name: str = ""
    os_accuracy: int = 0
    architecture: str = ""
    architecture_accuracy: int = 0
    ports: dict[str, PortService] = field(default_factory=dict)
    clues: list[Clue] = field(default_factory=list)
    os_version: str = ""
    os_cpes: list[str] = field(default_factory=list)

    def port_key(self, port: int, protocol: str = "tcp") -> str:
        return f"{port}/{protocol.lower()}"

    def get_or_create_port(self, port: int, protocol: str = "tcp") -> PortService:
        key = self.port_key(port, protocol)
        if key not in self.ports:
            self.ports[key] = PortService(port=port, protocol=protocol.lower())
        return self.ports[key]

    def open_ports_by_family(self) -> dict[ServiceFamily, list[PortService]]:
        grouped: dict[ServiceFamily, list[PortService]] = {}
        for svc in self.ports.values():
            if svc.state == "open":
                grouped.setdefault(svc.family, []).append(svc)
        return grouped


def _jsonify(value: Any) -> Any:
    """Recursively coerce sets/frozensets/tuples to lists for JSON serialization."""
    if isinstance(value, (set, frozenset, tuple)):
        return [_jsonify(v) for v in value]
    if isinstance(value, dict):
        return {k: _jsonify(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_jsonify(v) for v in value]
    if isinstance(value, Enum):
        return value.value
    return value


@dataclass
class CandidateModule:
    """A scored Metasploit exploit candidate matched to a host and service."""

    module: str
    target_ip: str
    port: int
    protocol: str = "tcp"
    score: float = 0.0
    matched_cves: list[str] = field(default_factory=list)
    matched_cpes: list[str] = field(default_factory=list)
    matched_product: str = ""
    matched_version: str = ""
    version_status: str = "unknown"
    module_type: str = "unknown"
    module_scope: str = "unknown"
    module_rank: str = "unknown"
    target_names: list[str] = field(default_factory=list)
    default_target: int | None = None
    side_effects: list[str] = field(default_factory=list)
    stability: list[str] = field(default_factory=list)
    reliability: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)
    module_options: dict[str, str] = field(default_factory=dict)
    supports_check: bool = False
    check_support: str = "unknown"
    module_cves: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe dict representation; coerces sets/tuples/enums."""
        payload = _jsonify(asdict(self))
        options: list[dict[str, Any]] = [{
            "action": "review_evidence",
            "available": True,
            "requires": [],
            "impact": "Read-only review of the match reasons and observed evidence.",
        }]
        options.append({
            "action": "metasploit_check",
            "available": self.supports_check,
            "requires": ["Metasploit installed", "target in authorized scope"],
            "impact": "Runs the module's check method when supported; may send network probes.",
        })
        options.append({
            "action": "exploit",
            "available": True,
            "enabled_by_default": False,
            "requires": ["--exploit", "interactive authorization", *self.prerequisites],
            "impact": "Runs the selected exploit module and may change or access the target.",
        })
        payload["verification_options"] = options
        return payload


@dataclass
class VerificationVerdict:
    """Final verification result from MSF check or evidence-based fallback."""

    candidate: CandidateModule
    status: VerdictStatus
    method: str
    confidence: VerdictConfidence = VerdictConfidence.LOW
    summary: str = ""
    evidence: list[str] = field(default_factory=list)
    raw_output: str = ""
    authorized_for_exploit: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value if isinstance(self.status, Enum) else str(self.status),
            "method": self.method,
            "confidence": (
                self.confidence.value
                if isinstance(self.confidence, Enum)
                else str(self.confidence)
            ),
            "summary": self.summary,
            "evidence": list(self.evidence),
            "authorized_for_exploit": self.authorized_for_exploit,
            "raw_output": self.raw_output,
            "candidate": self.candidate.to_dict(),
        }


@dataclass
class PipelineConfig:
    """Runtime settings resolved non-interactively from defaults, env, and CLI."""

    workspace: str = "default"
    lhost: str = ""
    lport: int = 4444
    msf_options: dict[str, str] = field(default_factory=dict)
    msf_module_options: dict[str, dict[str, str]] = field(default_factory=dict)
    output_dir: str = ""
    modules_file: str = ""
    msf_path: str = ""
    ruby_exec: bool = False
    dry_run: bool = False
    non_interactive: bool = False
    include_nvd_in_report: bool = False
    min_score: float = 20.0
    max_candidates_per_port: int = 5
    scan_profile: str = "standard"
    time_budget_minutes: int = 0
    vuln_checks: bool = False
    scan_authorized: bool = False
    verification_authorized: bool = False
    exploit_authorized: bool = False
