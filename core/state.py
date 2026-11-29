"""Run state persistence, artifact output, and execution summary for AutoSploit v2."""

from __future__ import annotations

import json
import os
import secrets
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.models import (
    CandidateModule,
    CoverageRecord,
    HostTarget,
    PipelineConfig,
    VerificationVerdict,
    _jsonify,
)


MAX_NSE_OUTPUT_IN_REPORT = 16384


def _truncate(text: str, limit: int = MAX_NSE_OUTPUT_IN_REPORT) -> str:
    s = str(text or "")
    return s if len(s) <= limit else s[:limit] + "…"


@dataclass
class RunSessionState:
    """Tracks pipeline progress, discovered intelligence, candidates, verdicts, and reports."""

    run_id: str
    started_at: str
    workspace: str
    dry_run: bool = False
    targets: dict[str, HostTarget] = field(default_factory=dict)
    nvd_by_cve: dict[str, dict[str, Any]] = field(default_factory=dict)
    cve_bin_tool_findings: list[dict[str, Any]] = field(default_factory=list)
    cve_inventory: list[dict[str, Any]] = field(default_factory=list)
    vulnerability_findings: list[dict[str, Any]] = field(default_factory=list)
    candidates: list[CandidateModule] = field(default_factory=list)
    verdicts: list[VerificationVerdict] = field(default_factory=list)
    exploit_results: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    scan_profile: str = "standard"
    time_budget_minutes: int = 0
    scan_scope: str = "top 1000 TCP ports"
    vulnerability_checks_enabled: bool = False
    scan_events: list[str] = field(default_factory=list)
    coverage: list[CoverageRecord] = field(default_factory=list)
    checkpoints: list[dict[str, Any]] = field(default_factory=list)
    scan_authorized: bool = False
    verification_authorized: bool = False
    exploit_authorized: bool = False

    # ── mutators ───────────────────────────────────────────────────────────
    def record_error(self, message: str) -> None:
        if message and message not in self.errors:
            self.errors.append(message)

    def record_scan_event(self, message: str) -> None:
        if message and len(self.scan_events) < 1000:
            self.scan_events.append(str(message))

    def record_coverage(
        self,
        check: str,
        status: str,
        *,
        source: str = "",
        target: str = "",
        service: str = "",
        reason: str = "",
        duration_seconds: float | None = None,
    ) -> None:
        """Record check coverage; status is completed/not_applicable/blocked/timed_out/skipped_budget/not_run."""
        allowed = {"completed", "incomplete", "not_applicable", "blocked", "timed_out", "skipped_budget", "not_run"}
        if status not in allowed:
            raise ValueError(f"unsupported coverage status: {status}")
        self.coverage.append(CoverageRecord(
            check=check,
            status=status,
            source=source,
            target=target,
            service=service,
            reason=reason,
            duration_seconds=duration_seconds,
        ))

    def record_checkpoint(self, stage: str, status: str, details: str = "") -> None:
        """Persist a lightweight resumability checkpoint after each pipeline stage."""
        self.checkpoints.append({
            "stage": str(stage),
            "status": str(status),
            "details": str(details),
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        })

    def add_target(self, target: HostTarget) -> None:
        if target.ip and target.ip not in self.targets:
            self.targets[target.ip] = target

    def add_candidate(self, candidate: CandidateModule) -> None:
        self.candidates.append(candidate)

    def add_verdict(self, verdict: VerificationVerdict) -> None:
        self.verdicts.append(verdict)

    def add_execution(self, result: dict[str, Any]) -> None:
        self.exploit_results.append(result)

    # ── serialization ──────────────────────────────────────────────────────
    def _serialize_targets(self) -> dict[str, Any]:
        serialized: dict[str, Any] = {}
        for ip, target in self.targets.items():
            serialized[ip] = {
                "ip": target.ip,
                "reachability": target.reachability,
                "hostname": target.hostname,
                "os_name": target.os_name,
                "os_accuracy": target.os_accuracy,
                "os_version": target.os_version,
                "os_cpes": list(target.os_cpes),
                "architecture": target.architecture,
                "architecture_accuracy": target.architecture_accuracy,
                "clues": [_jsonify(c.__dict__) for c in target.clues],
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
                        "nse_scripts": {
                            k: _truncate(v) for k, v in svc.nse_scripts.items()
                        },
                        "nse_cves": list(svc.nse_cves),
                        "follow_up_ran": svc.follow_up_ran,
                        "clues": [_jsonify(cl.__dict__) for cl in svc.clues],
                        "assessments": [_jsonify(item) for item in svc.assessments],
                    }
                    for key, svc in target.ports.items()
                },
            }
        return serialized

    def to_report_dict(self, include_nvd: bool = False) -> dict[str, Any]:
        """Serialize session state into a clean JSON-compatible report structure."""
        payload: dict[str, Any] = {
            "run_id": self.run_id,
            "started_at": self.started_at,
            "workspace": self.workspace,
            "dry_run": self.dry_run,
            "scan_coverage": {
                "profile": self.scan_profile,
                "scope": self.scan_scope,
                "time_budget_minutes": self.time_budget_minutes,
                "targeted_vulnerability_checks_enabled": self.vulnerability_checks_enabled,
                "events": list(self.scan_events),
                "checks": [item.to_dict() for item in self.coverage],
            },
            "targets": self._serialize_targets(),
            "candidates": [c.to_dict() for c in self.candidates],
            "cve_inventory": [_jsonify(item) for item in self.cve_inventory],
            "vulnerability_findings": [_jsonify(item) for item in self.vulnerability_findings],
            "cve_bin_tool_findings": [_jsonify(item) for item in self.cve_bin_tool_findings],
            "verdicts": [v.to_dict() for v in self.verdicts],
            "exploit_results": [_jsonify(r) for r in self.exploit_results],
            "checkpoints": [_jsonify(item) for item in self.checkpoints],
            "authorization": {
                "scan": self.scan_authorized,
                "verification": self.verification_authorized,
                "exploit": self.exploit_authorized,
            },
            "errors": list(self.errors),
        }
        if include_nvd:
            payload["nvd_by_cve"] = self.nvd_by_cve
        return payload

    def save_report(
        self,
        output_dir: str | Path,
        include_nvd: bool = False,
    ) -> Path:
        """Write JSON report to disk atomically and return the resulting file path."""
        out_path = Path(output_dir).expanduser()
        out_path.mkdir(parents=True, exist_ok=True)
        report_file = out_path / f"report_{self.run_id}.json"

        # Collision guard (still possible if caller reuses a run_id)
        if report_file.exists():
            report_file = out_path / f"report_{self.run_id}_{secrets.token_hex(3)}.json"

        payload = json.dumps(
            self.to_report_dict(include_nvd=include_nvd),
            indent=2,
            sort_keys=False,
        )
        tmp = report_file.with_suffix(".json.tmp")
        tmp.write_text(payload, encoding="utf-8")
        tmp.replace(report_file)
        pdf_file = report_file.with_suffix(".pdf")
        pdf_tmp = pdf_file.with_suffix(".pdf.tmp")
        try:
            from core.pdf_report import write_pdf_report

            write_pdf_report(self, pdf_tmp)
            pdf_tmp.replace(pdf_file)
        except Exception as exc:
            pdf_tmp.unlink(missing_ok=True)
            warnings.warn(
                f"Could not create the PDF report ({exc}); the JSON report was saved. "
                "Install project dependencies to enable PDF reports.",
                RuntimeWarning,
                stacklevel=2,
            )
        return report_file


def create_session_state(config: PipelineConfig) -> RunSessionState:
    """Initialize a fresh run session with UTC timestamp and collision-resistant run identifier."""
    now = datetime.now(timezone.utc)
    run_id = now.strftime("%Y%m%dT%H%M%SZ") + "_" + secrets.token_hex(3)
    return RunSessionState(
        run_id=run_id,
        started_at=now.isoformat(),
        workspace=config.workspace or "default",
        dry_run=config.dry_run,
        scan_profile=config.scan_profile,
        time_budget_minutes=config.time_budget_minutes,
        vulnerability_checks_enabled=config.vuln_checks,
        scan_authorized=config.scan_authorized,
        verification_authorized=config.verification_authorized,
        exploit_authorized=config.exploit_authorized,
    )


def resolve_output_dir(config: PipelineConfig) -> Path:
    """Resolve output artifact directory without interactive prompts."""
    if config.output_dir:
        return Path(config.output_dir).expanduser()
    xdg_state_home = os.environ.get("XDG_STATE_HOME")
    if xdg_state_home:
        return Path(xdg_state_home).expanduser() / "autosploit_v2" / (config.workspace or "default")
    reports_root = Path(__file__).resolve().parent.parent / "reports"
    return reports_root / (config.workspace or "default")
