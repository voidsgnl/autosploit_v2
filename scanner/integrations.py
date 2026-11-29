"""Optional adapters for specialist web and vulnerability assessment tools."""

from __future__ import annotations

import shutil
import subprocess
import json
from pathlib import Path
from typing import Callable

from core.models import AssessmentFinding, AssessmentResult, CoverageRecord


class ZapAdapter:
    def __init__(
        self,
        executable: str,
        runner: Callable[[list[str], int], subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self.executable = executable
        self.runner = runner

    def passive_baseline(
        self,
        url: str,
        report_dir: Path,
        timeout_seconds: int = 300,
    ) -> AssessmentResult:
        path = Path(self.executable).expanduser()
        resolved = str(path if path.exists() else shutil.which(str(path)) or "")
        result = AssessmentResult()
        if not resolved:
            result.coverage.append(CoverageRecord(
                check="optional_zap_passive",
                status="blocked",
                source="zap",
                target=url,
                reason="OWASP ZAP executable was not found.",
            ))
            return result

        report_dir.mkdir(parents=True, exist_ok=True)
        safe_target = "".join(
            ch if ch.isalnum() or ch in ".-_:" else "_"
            for ch in url
        ).strip("_")[:80]
        json_report = report_dir / f"zap_{safe_target or 'passive'}.json"
        cmd = [resolved, "-t", url, "-m", "1", "-J", str(json_report)]
        runner = self.runner or (
            lambda args, timeout: subprocess.run(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        )
        try:
            proc = runner(cmd, timeout_seconds)
        except (OSError, subprocess.SubprocessError) as exc:
            result.coverage.append(CoverageRecord(
                check="optional_zap_passive",
                status="timed_out" if isinstance(exc, subprocess.TimeoutExpired) else "blocked",
                source="zap",
                target=url,
                reason=f"ZAP did not complete: {exc}",
            ))
            return result

        status = "completed" if proc.returncode in (0, 1, 2) else "blocked"
        result.coverage.append(CoverageRecord(
            check="optional_zap_passive",
            status=status,
            source="zap",
            target=url,
            reason=(
                f"ZAP baseline completed (exit {proc.returncode})"
                if status == "completed"
                else f"ZAP baseline failed (exit {proc.returncode})"
            ),
        ))
        if json_report.exists():
            alerts: list[str] = []
            try:
                report = json.loads(json_report.read_text(encoding="utf-8", errors="replace"))
                raw_sites = report.get("site") or report.get("sites") or []
                if isinstance(raw_sites, dict):
                    raw_sites = [raw_sites]
                for site in raw_sites:
                    if not isinstance(site, dict):
                        continue
                    for alert in site.get("alerts") or []:
                        if not isinstance(alert, dict):
                            continue
                        name = str(alert.get("name") or alert.get("alert") or "Unnamed ZAP alert").strip()
                        risk = str(alert.get("riskdesc") or alert.get("risk") or "Unknown risk").strip()
                        count = len(alert.get("instances") or [])
                        alerts.append(f"{name} ({risk}, {count} instance(s))")
            except (OSError, json.JSONDecodeError, TypeError, ValueError):
                alerts = []
            result.findings.append(AssessmentFinding(
                title="ZAP passive report",
                observed=True,
                severity="informational",
                evidence=[
                    str(json_report),
                    *alerts[:20],
                ],
                source="zap",
                uncertainty="Passive findings require analyst review and do not confirm exploitability.",
            ))
        return result


class GreenboneAdapter:
    def __init__(
        self,
        executable: str,
        runner: Callable[[list[str], int], subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self.executable = executable
        self.runner = runner

    def availability(
        self,
        target: str,
        timeout_seconds: int = 30,
    ) -> AssessmentResult:
        path = Path(self.executable).expanduser()
        resolved = str(path if path.exists() else shutil.which(str(path)) or "")
        result = AssessmentResult()
        if not resolved:
            result.coverage.append(CoverageRecord(
                check="optional_greenbone_adapter",
                status="blocked",
                source="greenbone",
                target=target,
                reason="Greenbone/gvm-cli executable was not found.",
            ))
            return result

        runner = self.runner or (
            lambda args, timeout: subprocess.run(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        )
        try:
            proc = runner([resolved, "--help"], timeout_seconds)
        except (OSError, subprocess.SubprocessError) as exc:
            status = "timed_out" if isinstance(exc, subprocess.TimeoutExpired) else "blocked"
            result.coverage.append(CoverageRecord(
                check="optional_greenbone_adapter",
                status=status,
                source="greenbone",
                target=target,
                reason=f"Greenbone adapter could not run: {exc}",
            ))
            return result
        result.coverage.append(CoverageRecord(
            check="optional_greenbone_adapter",
            status="completed" if proc.returncode == 0 else "blocked",
            source="greenbone",
            target=target,
            reason=(
                "Greenbone/gvm-cli is available; scan configuration and credentials are required."
                if proc.returncode == 0
                else f"Greenbone/gvm-cli help failed (exit {proc.returncode})."
            ),
        ))
        return result
