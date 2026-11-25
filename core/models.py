"""Typed data models for the AutoSploit v2 analyst pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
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
    OTHER = "other"


class VerdictStatus(str, Enum):
    CONFIRMED_VULNERABLE = "confirmed_vulnerable"
    LIKELY_VULNERABLE = "likely_vulnerable"
    INCONCLUSIVE = "inconclusive"
    NOT_VULNERABLE = "not_vulnerable"


@dataclass
class Clue:
    """An extracted or enriched observation that narrows target/module selection."""

    source: str  # e.g., "nmap_sv", "nmap_nse", "shodan", "nvd", "followup"
    kind: str  # e.g., "product", "version", "cpe", "os", "cve", "http_title", "port_group"
    value: str
    confidence: float = 0.5
    metadata: dict[str, Any] = field(default_factory=dict)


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
    hostname: str = ""
    os_name: str = ""
    os_accuracy: int = 0
    architecture: str = ""
    architecture_accuracy: int = 0
    shodan_cves: list[str] = field(default_factory=list)
    shodan_tags: list[str] = field(default_factory=list)
    ports: dict[str, PortService] = field(default_factory=dict)  # key: "{port}/{protocol}"
    clues: list[Clue] = field(default_factory=list)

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
    version_status: str = "unknown"  # affected, outside_range, or unknown
    module_type: str = "unknown"  # remote, local, or unknown
    reasons: list[str] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)
    module_options: dict[str, str] = field(default_factory=dict)
    supports_check: bool = False
    check_support: str = "unknown"  # supported when explicitly declared; otherwise unknown


@dataclass
class VerificationVerdict:
    """Final verification result from MSF check or evidence-based fallback."""

    candidate: CandidateModule
    status: VerdictStatus
    method: str  # e.g., "msf_check", "fallback_evidence"
    confidence: str  # "high", "medium", "low"
    summary: str
    evidence: list[str] = field(default_factory=list)
    raw_output: str = ""
    authorized_for_exploit: bool = False


@dataclass
class PipelineConfig:
    """Runtime settings resolved non-interactively from defaults, env, and CLI."""

    workspace: str = "default"
    lhost: str = ""
    lport: int = 4444
    output_dir: str = ""
    modules_file: str = ""
    whitelist_file: str = ""
    shodan_api_key: str = ""
    nvd_api_key: str = ""
    nvd_cache_ttl_hours: int = 24
    max_candidates_per_port: int = 5
    msf_path: str = ""
    ruby_exec: bool = False
    dry_run: bool = False
    non_interactive: bool = False