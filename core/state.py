"""Run state persistence, artifact output, and execution summary for AutoSploit v2."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.models import (
    CandidateModule,
    HostTarget,
    PipelineConfig,
    VerificationVerdict,
)


@dataclass
class RunSessionState:
    """Tracks pipeline progress, discovered intelligence, candidates, verdicts, and reports."""

    run_id: str
    started_at: str
    workspace: str
    targets: dict[str, HostTarget] = field(default_factory=dict)
    nvd_by_cve: dict[str, dict[str, Any]] = field(default_factory=dict)
    candidates: list[CandidateModule] = field(default_factory=list)
    verdicts: list[VerificationVerdict] = field(default_factory=list)
    exploit_results: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def record_error(self, message: str) -> None:
        if message and message not in self.errors:
            self.errors.append(message)

    def to_report_dict(self) -> dict[str, Any]:
        """Serialize session state into a clean JSON-compatible report structure."""
        serialized_targets: dict[str, Any] = {}
        for ip, target in self.targets.items():
            serialized_targets[ip] = {
                "ip": target.ip,
                "hostname": target.hostname,
                "os_name": target.os_name,
                "os_accuracy": target.os_accuracy,
                "shodan_cves": list(target.shodan_cves),
                "shodan_tags": list(target.shodan_tags),
                "clues": [asdict(c) for c in target.clues],
                "ports": {
                    key: {
                        "port": svc.port,
                        "protocol": svc.protocol,
                        "state": svc.state,
                        "service_name": svc.service_name,
                        "family": svc.family.value,
                        "product": svc.product,
                        "version": svc.version,
                        "extrainfo": svc.extrainfo,
                        "cpe": list(svc.cpe),
                        "nse_scripts": dict(svc.nse_scripts),
                        "nse_cves": list(svc.nse_cves),
                        "follow_up_ran": svc.follow_up_ran,
                        "clues": [asdict(cl) for cl in svc.clues],
                    }
                    for key, svc in target.ports.items()
                },
            }

        serialized_verdicts = []
        for v in self.verdicts:
            serialized_verdicts.append(
                {
                    "status": v.status.value,
                    "method": v.method,
                    "confidence": v.confidence,
                    "summary": v.summary,
                    "evidence": list(v.evidence),
                    "authorized_for_exploit": v.authorized_for_exploit,
                    "candidate": asdict(v.candidate),
                }
            )

        return {
            "run_id": self.run_id,
            "started_at": self.started_at,
            "workspace": self.workspace,
            "targets": serialized_targets,
            "nvd_by_cve": self.nvd_by_cve,
            "candidates": [asdict(c) for c in self.candidates],
            "verdicts": serialized_verdicts,
            "exploit_results": self.exploit_results,
            "errors": list(self.errors),
        }

    def save_report(self, output_dir: str | Path) -> Path:
        """Write JSON report to disk and return the resulting file path."""
        out_path = Path(output_dir).expanduser()
        out_path.mkdir(parents=True, exist_ok=True)
        report_file = out_path / f"report_{self.run_id}.json"
        report_file.write_text(
            json.dumps(self.to_report_dict(), indent=2, sort_keys=False),
            encoding="utf-8",
        )
        return report_file


def create_session_state(config: PipelineConfig) -> RunSessionState:
    """Initialize a fresh run session with UTC timestamp and run identifier."""
    now = datetime.now(timezone.utc)
    run_id = now.strftime("%Y%m%dT%H%M%SZ")
    return RunSessionState(
        run_id=run_id,
        started_at=now.isoformat(),
        workspace=config.workspace or "default",
    )


def resolve_output_dir(config: PipelineConfig) -> Path:
    """Resolve output artifact directory without interactive prompts."""
    if config.output_dir:
        return Path(config.output_dir).expanduser()
    base = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state"))
    return base / "autosploit_v2" / (config.workspace or "default")