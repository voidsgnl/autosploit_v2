"""Metasploit module discovery, check runner, option resolver, and controlled executor."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Callable

from core.models import (
    CandidateModule,
    HostTarget,
    PortService,
    VerificationVerdict,
    VerdictStatus,
)
from verifier.fallback_analyzer import FallbackEvidenceAnalyzer


MODULE_PATH_RE = re.compile(r"^exploit/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+$")
MSF_PREFLIGHT_TIMEOUT_SECONDS = 30
SESSION_OPENED_RE = re.compile(
    r"\b(?:meterpreter|command shell|shell)\s+session\s+\d+\s+opened\b",
    re.IGNORECASE,
)
OptionPrompt = Callable[[CandidateModule, list[tuple[str, str]]], dict[str, str]]
AUXILIARY_PROBE_OPTIONS: dict[str, dict[str, str]] = {
    "auxiliary/scanner/smb/smb_ms17_010": {
        "CHECK_DOPU": "false",
        "CHECK_ARCH": "false",
        "CHECK_PIPE": "false",
    },
    "auxiliary/scanner/rdp/cve_2019_0708_bluekeep": {
        "ACTION": "Scan",
    },
    "auxiliary/scanner/smtp/smtp_ntlm_domain": {
        "EHLO_DOMAIN": "localhost",
    },
}


def discover_msf_modules(
    custom_roots: list[str] | None = None,
    msf_path: str = "",
    ruby_exec: bool = False,  # noqa: ARG001  (reserved for future RC-based discovery)
) -> list[str]:
    """Discover local Metasploit exploit module paths.

    Searches, in order:
    1. ``custom_roots`` supplied by the caller.
    2. The directory next to the resolved ``msf_path`` binary
       (``<msf_prefix>/modules/exploits``).
    3. ``$MSF_MODULES_PATH`` environment variable.
    4. Well-known system install locations.
    """
    roots: list[Path] = []
    for r in custom_roots or []:
        p = Path(r).expanduser()
        if p.is_dir():
            roots.append(p)

    # Derive a modules root from the msfconsole binary location when given.
    resolved_binary = msf_path or shutil.which("msfconsole") or ""
    if resolved_binary:
        binary_path = Path(resolved_binary).expanduser().resolve()
        # msfconsole typically lives at <prefix>/bin/msfconsole; modules are at
        # <prefix>/modules/exploits  or  <prefix>/embedded/framework/modules/exploits
        for candidate in (
            binary_path.parent.parent / "modules" / "exploits",
            binary_path.parent.parent / "embedded" / "framework" / "modules" / "exploits",
        ):
            if candidate.is_dir():
                roots.append(candidate)

    env_root = os.environ.get("MSF_MODULES_PATH", "").strip()
    if env_root:
        p = Path(env_root).expanduser()
        roots.append(p / "exploits" if p.name == "modules" else p)

    roots.extend(
        [
            Path("/opt/metasploit-framework/embedded/framework/modules/exploits"),
            Path("/usr/share/metasploit-framework/modules/exploits"),
            Path("/usr/local/share/metasploit-framework/modules/exploits"),
        ]
    )

    modules: set[str] = set()
    seen_roots: set[str] = set()
    for root in roots:
        try:
            resolved = root.resolve()
        except OSError:
            continue
        key = os.path.normcase(str(resolved))
        if key in seen_roots or not resolved.is_dir():
            continue
        seen_roots.add(key)

        for current_root, dirs, files in os.walk(resolved):
            dirs.sort()
            for fname in files:
                if not fname.endswith(".rb"):
                    continue
                rel = Path(current_root, fname).relative_to(resolved)
                mod_path = rel.with_suffix("").as_posix()
                if mod_path and not mod_path.startswith("../"):
                    modules.add("exploit/" + mod_path)

    return sorted(modules)


def _quote_rc_value(val: str) -> str:
    text = str(val)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ValueError("Metasploit RC values cannot contain control characters")
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _classify_check_output(raw_text: str, returncode: int) -> tuple[str, VerdictStatus | None, str]:
    """Map msfconsole check output into a classification label and optional direct verdict."""
    text = (raw_text or "").lower()

    if re.search(
        r"\b(?:target is not vulnerable|target is not exploitable|not exploitable|"
        r"not vulnerable|does not appear to be vulnerable|doesn't appear to be vulnerable|"
        r"appears safe|checkcode::safe)\b",
        text,
    ):
        return "safe", VerdictStatus.NOT_VULNERABLE, "Target reported safe / not vulnerable by MSF check"

    if re.search(r"\b(?:checkcode::vulnerable|target is vulnerable)\b", text):
        return "vulnerable", VerdictStatus.CONFIRMED_VULNERABLE, "Target confirmed vulnerable by MSF check"

    if re.search(r"\b(?:checkcode::appears|target appears to be vulnerable)\b", text):
        return "appears", None, "MSF check reported target appears vulnerable (corroboration needed)"

    if re.search(r"\bcheckcode::detected\b", text):
        return "detected", None, "Service/version detected by MSF check (vulnerability unconfirmed)"

    if "optionvalidateerror" in text or re.search(r"(?:failed|unable) to validate\b", text):
        return "needs_config", None, "MSF module option validation failed"

    if re.search(
        r"(?:does not support|doesn't support|not supported|unsupported)\s+(?:the\s+)?check|"
        r"undefined method ['\"]check['\"]|notimplementederror",
        text,
    ):
        return "unsupported", None, "Module explicitly reports that its check method is unsupported"

    if returncode != 0:
        return "error", None, f"msfconsole exited with status {returncode}"

    return "inconclusive", None, "MSF produced no definitive CheckCode; support or result is unknown"


def _parse_option_table(raw_text: str) -> dict[str, tuple[str, bool, str]] | None:
    """Return option names, current values, required flags, and descriptions."""
    options: dict[str, tuple[str, bool, str]] = {}
    in_table = False
    row_re = re.compile(r"^\s*(\S+)\s+(.*?)\s{2,}(yes|no)\s{2,}(.*)$", re.IGNORECASE)
    for line in (raw_text or "").splitlines():
        lowered = line.lower()
        if "name" in lowered and "current setting" in lowered and "required" in lowered:
            in_table = True
            continue
        if not in_table:
            continue
        if not line.strip():
            continue
        if re.match(r"^\s*\+[-+]+\s*$", line):
            continue
        match = row_re.match(line)
        if not match:
            # Stop at the next non-table section rather than guessing.
            if options:
                break
            continue
        name, current, is_required, description = match.groups()
        options[name.upper()] = (
            current.strip(), is_required.lower() == "yes", description.strip(),
        )
    return options if in_table else None


def _parse_required_options(raw_text: str) -> set[str] | None:
    """Extract required option names from the Metasploit 'show options' table."""
    options = _parse_option_table(raw_text)
    if options is None:
        return None
    return {name for name, (_current, required, _description) in options.items() if required}


def _missing_required_options(
    raw_text: str,
    supplied: dict[str, str],
) -> list[str] | None:
    """Return missing required options, or None when the schema is unavailable.

    RHOSTS/RHOST and RPORT are supplied by the target itself; every other
    required option must be explicitly present in the existing module options.
    """
    built_in = {"RHOST", "RHOSTS", "RPORT"}
    normalized = {
        str(key).strip().upper(): str(value).strip()
        for key, value in (supplied or {}).items()
    }
    required = _parse_required_options(raw_text)
    if required is None:
        return None
    options = _parse_option_table(raw_text) or {}
    for name, (current, is_required, _description) in options.items():
        if is_required and current:
            normalized.setdefault(name, current)
    return sorted(
        name for name in required
        if name not in built_in and not normalized.get(name)
    )


def _required_option_prompts(
    raw_text: str,
    supplied: dict[str, str],
) -> list[tuple[str, str]]:
    """Return missing required option names and their Metasploit descriptions."""
    options = _parse_option_table(raw_text) or {}
    missing = set(_missing_required_options(raw_text, supplied) or [])
    return [
        (name, description)
        for name, (_current, required, description) in options.items()
        if required and name in missing
    ]


def _redact_option_values(raw_text: str, options: dict[str, str]) -> str:
    """Keep option values typed for this run out of saved tool output."""
    redacted = raw_text or ""
    values = sorted(
        {str(value) for value in options.values() if str(value)},
        key=len,
        reverse=True,
    )
    for value in values:
        redacted = redacted.replace(value, "[configured value]")
    return redacted


class MetasploitRunner:
    """Runs non-destructive check probes and authorized exploit execution via msfconsole."""

    def __init__(
        self,
        msf_path: str = "",
        ruby_exec: bool = False,
        workspace: str = "default",
        lhost: str = "",
        lport: int = 4444,
        msf_options: dict[str, str] | None = None,
        msf_module_options: dict[str, dict[str, str]] | None = None,
        option_prompt: OptionPrompt | None = None,
        timeout: int = 180,
        use_sudo: bool = False,
        fallback_analyzer: FallbackEvidenceAnalyzer | None = None,
        runner: Callable[[list[str], int], subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self.msf_path = msf_path or shutil.which("msfconsole") or "msfconsole"
        self.ruby_exec = ruby_exec
        self.workspace = workspace or "default"
        self.lhost = lhost
        self.lport = int(lport)
        self.msf_options = {
            str(key).strip().upper(): str(value)
            for key, value in (msf_options or {}).items()
            if str(key).strip() and str(value).strip()
        }
        self.msf_module_options = {
            str(module).strip(): {
                str(key).strip().upper(): str(value)
                for key, value in options.items()
                if str(key).strip() and str(value).strip()
            }
            for module, options in (msf_module_options or {}).items()
            if str(module).strip() and isinstance(options, dict)
        }
        self.option_prompt = option_prompt
        self._resolved_module_options: dict[tuple[str, str, int, str], dict[str, str]] = {}
        self.timeout = timeout
        self.use_sudo = use_sudo
        self.fallback = fallback_analyzer or FallbackEvidenceAnalyzer()
        self._runner = runner or self._default_run

    @staticmethod
    def _default_run(args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def _build_command(self, rc_path: str) -> list[str]:
        cmd: list[str] = []
        if self.use_sudo and shutil.which("sudo"):
            cmd.extend(["sudo", "-n"])
        if self.ruby_exec:
            cmd.append("ruby")
        cmd.extend([self.msf_path, "-q", "-r", rc_path])
        return cmd

    def _execute_rc(self, lines: list[str]) -> tuple[str, int]:
        rc_file = tempfile.NamedTemporaryFile(mode="w", suffix=".rc", delete=False, encoding="utf-8")
        try:
            rc_file.write("\n".join(lines) + "\n")
            rc_file.flush()
            rc_path = rc_file.name
        finally:
            rc_file.close()

        try:
            proc = self._runner(self._build_command(rc_path), self.timeout)
            combined = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()
            return combined, proc.returncode
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout if isinstance(exc.stdout, str) else ""
            return f"{out}\n[timeout after {self.timeout}s]".strip(), 124
        except OSError as exc:
            return f"[launch error: {exc}]", 1
        finally:
            try:
                os.unlink(rc_path)
            except OSError:
                pass

    def preflight_check(self) -> tuple[bool, str]:
        """Verify that msfconsole is reachable before running any RC files.

        Returns ``(True, path)`` on success or ``(False, error_message)`` on failure.
        """
        binary = shutil.which(self.msf_path) or (
            self.msf_path if Path(self.msf_path).is_file() else None
        )
        if not binary:
            return False, (
                f"msfconsole not found: '{self.msf_path}' is not on PATH and is not a file. "
                "Install Metasploit or pass --msf-path / set MSFCONSOLE_PATH."
            )
        try:
            proc = subprocess.run(
                [binary, "--version"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=MSF_PREFLIGHT_TIMEOUT_SECONDS,
                check=False,
            )
            version_line = (proc.stdout or proc.stderr or "").strip().splitlines()[0] if (proc.stdout or proc.stderr) else ""
            return True, version_line or binary
        except FileNotFoundError:
            return False, f"msfconsole binary not executable: '{binary}'"
        except subprocess.TimeoutExpired:
            return False, (
                f"msfconsole --version did not respond within "
                f"{MSF_PREFLIGHT_TIMEOUT_SECONDS}s (binary: '{binary}'); "
                "Metasploit checks were skipped. If this is the first run, "
                "let Metasploit finish initializing and retry."
            )
        except OSError as exc:
            return False, f"OS error launching msfconsole: {exc}"

    def verify_candidate(
        self,
        candidate: CandidateModule,
        target: HostTarget | None = None,
        service: PortService | None = None,
        nvd_by_cve: dict[str, dict] | None = None,
        dry_run: bool = False,
    ) -> VerificationVerdict:
        """Inspect required options, run a non-destructive check, then classify its evidence."""
        if not MODULE_PATH_RE.fullmatch(candidate.module):
            return self.fallback.analyze(
                candidate,
                target=target,
                service=service,
                nvd_by_cve=nvd_by_cve,
                reason_prefix="Invalid or non-exploit module path; used evidence fallback",
            )

        if dry_run:
            return self.fallback.analyze(
                candidate,
                target=target,
                service=service,
                nvd_by_cve=nvd_by_cve,
                reason_prefix="Dry-run mode enabled; skipped live MSF check",
            )

        configured_options = {
            **self.msf_options,
            **self.msf_module_options.get(candidate.module, {}),
            **(candidate.module_options or {}),
        }
        if self.lhost:
            configured_options.setdefault("LHOST", self.lhost)
            configured_options.setdefault("LPORT", str(self.lport))
        inspect_lines = [
            f"use {_quote_rc_value(candidate.module)}",
            f"set RHOSTS {_quote_rc_value(candidate.target_ip)}",
            f"set RPORT {_quote_rc_value(str(candidate.port))}",
            "show options",
            "exit -y",
        ]
        option_output, option_code = self._execute_rc(inspect_lines)
        if option_code != 0:
            summary = "MSF option inspection failed; verification was skipped"
            return VerificationVerdict(
                candidate=candidate,
                status=VerdictStatus.INCONCLUSIVE,
                method="msf_option_validation",
                confidence="low",
                summary=summary,
                evidence=[summary],
                raw_output=option_output,
            )

        option_schema = _parse_option_table(option_output)
        missing_options = _missing_required_options(option_output, configured_options)
        if missing_options is None:
            summary = "MSF option schema could not be read; verification was skipped"
            return VerificationVerdict(
                candidate=candidate,
                status=VerdictStatus.INCONCLUSIVE,
                method="msf_option_validation",
                confidence="low",
                summary=summary,
                evidence=[summary],
                raw_output=option_output,
            )
        if missing_options and self.option_prompt:
            prompted = self.option_prompt(
                candidate,
                _required_option_prompts(option_output, configured_options),
            )
            configured_options.update({
                str(name).strip().upper(): str(value).strip()
                for name, value in (prompted or {}).items()
                if str(name).strip() and str(value).strip()
            })
            missing_options = _missing_required_options(option_output, configured_options)
        if missing_options:
            missing_text = ", ".join(missing_options)
            summary = f"MSF check skipped; required module options are not configured: {missing_text}"
            return VerificationVerdict(
                candidate=candidate,
                status=VerdictStatus.INCONCLUSIVE,
                method="msf_option_validation",
                confidence="low",
                summary=summary,
                evidence=[summary],
                raw_output=option_output,
            )

        supported_options = set(option_schema or {})
        configured_options = {
            name: value for name, value in configured_options.items()
            if name.upper() in supported_options
        }
        self._resolved_module_options[
            (candidate.module, candidate.target_ip, candidate.port, candidate.protocol)
        ] = dict(configured_options)
        rc_lines = [
            f"use {_quote_rc_value(candidate.module)}",
            f"set RHOSTS {_quote_rc_value(candidate.target_ip)}",
            f"set RPORT {_quote_rc_value(str(candidate.port))}",
        ]
        for opt_k, opt_v in configured_options.items():
            rc_lines.append(f"set {_quote_rc_value(str(opt_k).upper())} {_quote_rc_value(str(opt_v))}")
        rc_lines.extend(["check", "exit -y"])
        output, code = self._execute_rc(rc_lines)
        label, direct_verdict, summary = _classify_check_output(output, code)
        safe_output = _redact_option_values(output, configured_options)

        if direct_verdict == VerdictStatus.CONFIRMED_VULNERABLE:
            return VerificationVerdict(
                candidate=candidate,
                status=VerdictStatus.CONFIRMED_VULNERABLE,
                method="msf_check",
                confidence="high",
                summary=summary,
                evidence=[summary, *candidate.reasons],
                raw_output=safe_output,
            )

        if direct_verdict == VerdictStatus.NOT_VULNERABLE:
            return VerificationVerdict(
                candidate=candidate,
                status=VerdictStatus.NOT_VULNERABLE,
                method="msf_check",
                confidence="high",
                summary=summary,
                evidence=[summary],
                raw_output=safe_output,
            )

        # Automatic fallback for unsupported, unknown, appears, detected, or option/error cases
        return self.fallback.analyze(
            candidate,
            target=target,
            service=service,
            nvd_by_cve=nvd_by_cve,
            reason_prefix=f"MSF check ({label}): {summary}",
        )

    def run_auxiliary_probe(
        self,
        module: str,
        target_ip: str,
        port: int,
    ) -> tuple[str, int]:
        """Run one narrowly allowlisted auxiliary probe against a single service."""
        if module not in AUXILIARY_PROBE_OPTIONS:
            raise ValueError(f"Auxiliary probe is not allowlisted: {module}")
        if not 1 <= int(port) <= 65535:
            raise ValueError(f"Invalid auxiliary target port: {port}")

        rc_lines = [
            f"use {_quote_rc_value(module)}",
            f"set RHOSTS {_quote_rc_value(target_ip)}",
            f"set RPORT {_quote_rc_value(str(int(port)))}",
            "set THREADS 1",
        ]
        for name, value in AUXILIARY_PROBE_OPTIONS[module].items():
            rc_lines.append(f"set {name} {_quote_rc_value(value)}")
        rc_lines.extend(["run", "exit -y"])
        return self._execute_rc(rc_lines)

    def execute_authorized_exploit(
        self,
        verdict: VerificationVerdict,
        dry_run: bool = False,
    ) -> dict[str, object]:
        """Execute a single explicitly authorized exploit module and inspect session output."""
        cand = verdict.candidate
        if not verdict.authorized_for_exploit:
            return {
                "module": cand.module,
                "target": f"{cand.target_ip}:{cand.port}",
                "status": "skipped_unauthorized",
                "sessions": [],
            }

        if dry_run:
            return {
                "module": cand.module,
                "target": f"{cand.target_ip}:{cand.port}",
                "status": "dry_run",
                "sessions": [],
            }

        candidate_key = (cand.module, cand.target_ip, cand.port, cand.protocol)
        configured_options = {
            **self.msf_options,
            **self.msf_module_options.get(cand.module, {}),
            **self._resolved_module_options.get(candidate_key, {}),
            **(cand.module_options or {}),
        }
        if self.lhost:
            configured_options.setdefault("LHOST", self.lhost)
            configured_options.setdefault("LPORT", str(self.lport))
        inspect_lines = [
            f"use {_quote_rc_value(cand.module)}",
            f"set RHOSTS {_quote_rc_value(cand.target_ip)}",
            f"set RPORT {_quote_rc_value(str(cand.port))}",
            "show options",
            "exit -y",
        ]
        option_output, option_code = self._execute_rc(inspect_lines)
        if option_code != 0:
            return {
                "module": cand.module,
                "target": f"{cand.target_ip}:{cand.port}/{cand.protocol}",
                "status": "option_inspection_failed",
                "sessions": [],
                "raw_output": option_output,
            }
        option_schema = _parse_option_table(option_output)
        if option_schema is None:
            return {
                "module": cand.module,
                "target": f"{cand.target_ip}:{cand.port}/{cand.protocol}",
                "status": "option_schema_unavailable",
                "sessions": [],
                "raw_output": option_output,
            }
        missing_options = _missing_required_options(option_output, configured_options)
        if missing_options:
            return {
                "module": cand.module,
                "target": f"{cand.target_ip}:{cand.port}/{cand.protocol}",
                "status": "missing_required_options",
                "missing_options": missing_options,
                "sessions": [],
                "raw_output": option_output,
            }
        supported_options = set(option_schema)
        configured_options = {
            name: value for name, value in configured_options.items()
            if name.upper() in supported_options
        }
        rc_lines = [
            f"use {_quote_rc_value(cand.module)}",
            f"set RHOSTS {_quote_rc_value(cand.target_ip)}",
            f"set RPORT {_quote_rc_value(str(cand.port))}",
        ]
        for opt_k, opt_v in configured_options.items():
            rc_lines.append(f"set {_quote_rc_value(str(opt_k).upper())} {_quote_rc_value(str(opt_v))}")
        rc_lines.extend(["exploit -j", "exit -y"])

        output, code = self._execute_rc(rc_lines)
        safe_output = _redact_option_values(output, configured_options)
        sessions = [line.strip() for line in output.splitlines() if SESSION_OPENED_RE.search(line)]
        status = "session_opened" if sessions else ("completed_no_session" if code == 0 else f"exit_{code}")
        return {
            "module": cand.module,
            "target": f"{cand.target_ip}:{cand.port}/{cand.protocol}",
            "status": status,
            "sessions": sessions,
            "raw_output": safe_output,
        }
