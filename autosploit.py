"""CLI entrypoint and 4-stage orchestrator for AutoSploit v2."""

from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
from pathlib import Path
from typing import Any

from core.auth import select_authorized_verdicts
from core.models import (
    CandidateModule,
    HostTarget,
    PipelineConfig,
    PortService,
    VerificationVerdict,
    VerdictConfidence,
    VerdictStatus,
)
from core.state import (
    RunSessionState,
    create_session_state,
    resolve_output_dir,
)
from core.targets import TargetInputError, resolve_targets
from scanner.matcher import StrictCandidateMatcher
from scanner.nmap_runner import IterativeNmapScanner
from ui.progress import (
    console,
    print_candidates_table,
    print_intel_table,
    print_verdicts_table,
    print_warning,
    stage1_discovery,
    stage3_matching,
    stage4_verification,
)
from verifier.msf_runner import MetasploitRunner, discover_msf_modules
from verifier.module_metadata import discover_msf_module_metadata


DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "config" / "defaults.json"
DEFAULT_STATE_DIR = Path.home() / ".local" / "state" / "autosploit_v2"


# ── config loading ─────────────────────────────────────────────────────────

def load_config(
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    explicit: bool = False,
) -> dict[str, Any]:
    """Load JSON configuration defaults if present, warning if an explicit file is missing/invalid."""
    path = Path(config_path).expanduser()
    if not path.exists():
        if explicit:
            print_warning(
                f"Config file '{path}' was not found; continuing with built-in defaults.",
                [
                    "sudo ./start.sh -t 127.0.0.1",
                    "sudo ./start.sh -t 127.0.0.1 --config config/defaults.json",
                ],
            )
        return {}
    if path.is_dir():
        print_warning(
            f"Config path '{path}' is a directory, not a JSON file; continuing with built-in defaults.",
            ["sudo ./start.sh -t 127.0.0.1 --config config/defaults.json"],
        )
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            print_warning(
                f"Config file '{path}' must contain a JSON object; continuing with built-in defaults.",
                ["sudo ./start.sh -t 127.0.0.1 --config config/defaults.json"],
            )
            return {}
        return data
    except (OSError, json.JSONDecodeError) as exc:
        print_warning(
            f"Could not read or parse config file '{path}' ({exc}); continuing with built-in defaults.",
            ["sudo ./start.sh -t 127.0.0.1 --config config/defaults.json"],
        )
        return {}


# ── arg parsing ────────────────────────────────────────────────────────────

def validate_port_spec(value: str) -> str:
    """Validate Nmap TCP port lists/ranges without allowing malformed or out-of-range values."""
    if not value or not value.strip():
        raise argparse.ArgumentTypeError("port specification cannot be empty")

    for item in value.split(","):
        item = item.strip()
        if not item:
            raise argparse.ArgumentTypeError("empty item in port specification")
        parts = item.split("-")
        if len(parts) not in (1, 2) or any(not part.isdigit() for part in parts):
            raise argparse.ArgumentTypeError(
                f"invalid port item '{item}'; use ports, ranges, or comma-separated combinations"
            )
        start = int(parts[0])
        end = int(parts[-1])
        if not 1 <= start <= 65535 or not 1 <= end <= 65535:
            raise argparse.ArgumentTypeError("ports must be between 1 and 65535")
        if start > end:
            raise argparse.ArgumentTypeError(f"invalid descending port range '{item}'")

    return value.strip()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="autosploit",
        description=(
            "AutoSploit v2 — modular reconnaissance, candidate matching, "
            "and Metasploit verification."
        ),
        formatter_class=lambda prog: argparse.HelpFormatter(
            prog, width=100, max_help_position=32
        ),
    )

    targets = parser.add_argument_group("Target selection")
    targets.add_argument(
        "-t", "--target", nargs="+", default=[],
        help="Target IP, hostname, comma-separated list, or CIDR.",
    )
    targets.add_argument(
        "-T", "--targets-file", default="",
        help="File containing targets (IPs, hostnames, or CIDRs; '#' comments allowed).",
    )
    targets.add_argument(
        "--max-hosts", type=int, default=4096,
        help="Maximum expanded hosts allowed from CIDR ranges (default: 4096).",
    )
    targets.add_argument(
        "-p", "--ports", type=validate_port_spec, default=None,
        help="Ports to scan (e.g. 22,80,443 or 1-1024 or 22,80,8000-8100; default: top 1000).",
    )

    msf = parser.add_argument_group("Metasploit configuration")
    msf.add_argument(
        "--modules-file", default="",
        help="Optional file listing Metasploit module paths (one per line).",
    )
    msf.add_argument(
        "--msf-path", default="",
        help="Path to msfconsole binary (overrides PATH and defaults).",
    )
    msf.add_argument(
        "--ruby-exec", action="store_true",
        help="Execute msfconsole via 'ruby <msfconsole>'.",
    )
    msf.add_argument(
        "--sudo", action="store_true",
        help="Prefix Metasploit invocations with 'sudo -n'.",
    )
    msf.add_argument(
        "--workspace", default="",
        help="Metasploit workspace name (default: 'default').",
    )
    msf.add_argument(
        "--lhost", default="",
        help="Local listener IP, if needed.",
    )
    msf.add_argument(
        "--lport", type=int, default=4444,
        help="Local listener port (default: 4444).",
    )

    matching = parser.add_argument_group("Matching")
    matching.add_argument(
        "--max-candidates-per-port", "--max-candidates-per-service",
        dest="max_candidates_per_port", type=int, default=5,
        help=(
            "Maximum ranked candidates retained per port (default: 5). "
            "--max-candidates-per-service is a deprecated alias."
        ),
    )
    matching.add_argument(
        "--min-score", type=float, default=20.0,
        help=(
            "Minimum match score required to keep a candidate (default: 20.0). "
            "Values below the matcher's internal floor (20.0) behave as that floor."
        ),
    )

    run = parser.add_argument_group("Run controls")
    run.add_argument(
        "--dry-run", action="store_true",
        help="Skip live Metasploit checks and execution.",
    )
    run.add_argument(
        "-y", "--yes", action="store_true",
        help="Non-interactive authorization mode.",
    )

    output = parser.add_argument_group("Output and configuration")
    output.add_argument(
        "--report-dir", default="",
        help="Directory for session JSON reports.",
    )
    output.add_argument(
        "--config", default=str(DEFAULT_CONFIG_PATH),
        help="Path to JSON configuration file.",
    )
    output.add_argument(
        "--include-nvd", action="store_true",
        help="Include the (large) NVD CVE record dump in the session report.",
    )
    return parser.parse_args(argv)


# ── module discovery ───────────────────────────────────────────────────────

def _load_modules(modules_file: str, msf_path: str, ruby_exec: bool) -> list[str]:
    """Load modules from a file if provided, otherwise discover via Metasploit."""
    if modules_file:
        path = Path(modules_file).expanduser()
        if not path.exists():
            print_warning(
                f"Modules file '{path}' was not found; falling back to discovered Metasploit modules.",
                [
                    "sudo ./start.sh -t 127.0.0.1",
                    'printf "exploit/linux/ssh/example\\n" > modules.txt && sudo ./start.sh -t 127.0.0.1 --modules-file modules.txt',
                ],
            )
            return discover_msf_modules(msf_path=msf_path, ruby_exec=ruby_exec)

        if path.is_dir():
            print_warning(
                f"Modules path '{path}' is a directory, not a file; falling back to discovered Metasploit modules.",
                [
                    "sudo ./start.sh -t 127.0.0.1",
                    "sudo ./start.sh -t 127.0.0.1 --modules-file modules.txt",
                ],
            )
            return discover_msf_modules(msf_path=msf_path, ruby_exec=ruby_exec)

        try:
            raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            print_warning(
                f"Could not read modules file '{path}' ({exc}); falling back to discovered Metasploit modules.",
                ["sudo ./start.sh -t 127.0.0.1 --modules-file modules.txt"],
            )
            return discover_msf_modules(msf_path=msf_path, ruby_exec=ruby_exec)

        modules: list[str] = []
        for line in raw_lines:
            cleaned = line.split("#", 1)[0].strip()
            if cleaned and cleaned not in modules:
                modules.append(cleaned)
        if modules:
            return modules

        print_warning(
            f"Modules file '{path}' contains no module entries; falling back to discovered Metasploit modules.",
            [
                'printf "exploit/linux/ssh/example\\n" > modules.txt && sudo ./start.sh -t 127.0.0.1 --modules-file modules.txt',
                "sudo ./start.sh -t 127.0.0.1",
            ],
        )
    return discover_msf_modules(msf_path=msf_path, ruby_exec=ruby_exec)


# ── table printers ─────────────────────────────────────────────────────────

def _print_consolidated_intel(targets: list[HostTarget]) -> None:
    print_intel_table(targets)


def _print_candidates(candidates: list[CandidateModule]) -> None:
    print_candidates_table(candidates)


def _print_verdicts(verdicts: list[VerificationVerdict]) -> None:
    print_verdicts_table(verdicts)


# ── main pipeline ──────────────────────────────────────────────────────────

def run_pipeline(args: argparse.Namespace) -> int:
    explicit_config = str(Path(args.config).expanduser()) != str(DEFAULT_CONFIG_PATH)
    cfg = load_config(args.config, explicit=explicit_config)

    if args.max_hosts <= 0:
        print_warning(
            f"--max-hosts must be greater than 0 (got {args.max_hosts}).",
            [
                "sudo ./start.sh -t 192.168.1.0/28 --max-hosts 16",
                "sudo ./start.sh -t 127.0.0.1",
            ],
        )
        return 2

    try:
        targets = resolve_targets(
            cli_targets=args.target,
            targets_file=args.targets_file or None,
            max_hosts=args.max_hosts,
        )
    except TargetInputError as exc:
        print_warning(exc.warning, exc.examples)
        return 2

    if not targets:
        print_warning(
            "No valid targets provided.",
            [
                "sudo ./start.sh -t 127.0.0.1",
                "sudo ./start.sh -t 192.168.1.0/24",
                'printf "127.0.0.1\\n" > targets.txt && sudo ./start.sh -T targets.txt',
            ],
        )
        return 2

    # ── Resolve config ───────────────────────────────────────────────────
    workspace = args.workspace or cfg.get("workspace") or "default"
    msf_path = args.msf_path or cfg.get("msf_path") or os.environ.get("MSFCONSOLE_PATH", "")
    ruby_exec = bool(args.ruby_exec or cfg.get("ruby_exec", False))
    lhost = args.lhost or cfg.get("lhost") or os.environ.get("LHOST", "")
    lport = int(args.lport or cfg.get("lport") or os.environ.get("LPORT", "4444"))
    use_sudo = bool(getattr(args, "sudo", False))

    pipeline_cfg = PipelineConfig(
        workspace=workspace,
        lhost=lhost,
        lport=lport,
        output_dir=args.report_dir or cfg.get("report_dir", ""),
        modules_file=args.modules_file or "",
        msf_path=msf_path,
        ruby_exec=ruby_exec,
        dry_run=args.dry_run,
        non_interactive=args.yes,
        include_nvd_in_report=bool(args.include_nvd),
        min_score=float(args.min_score),
        max_candidates_per_port=int(args.max_candidates_per_port),
    )

    session: RunSessionState = create_session_state(pipeline_cfg)
    report_dir = resolve_output_dir(pipeline_cfg)

    # ── Stage 1 & 2: discovery + deep probing ────────────────────────────
    scanner = IterativeNmapScanner()
    target_ips = [t.ip for t in targets]

    with stage1_discovery(len(targets)) as (prog, task):
        prog.update(task, detail=f"{len(targets)} target(s) queued")

        def _on_progress(msg: str) -> None:
            prog.update(task, detail=msg.strip())

        targets_by_ip = scanner.run_pipeline(
            target_ips, on_progress=_on_progress, ports=args.ports
        )

    responsive_hosts = list(targets_by_ip.values())
    for host in responsive_hosts:
        session.add_target(host)

    open_port_count = sum(
        1 for h in responsive_hosts for s in h.ports.values() if s.state == "open"
    )
    console.print(
        f"[ok]✔[/ok] Stage 1–2 complete: "
        f"[bold]{len(responsive_hosts)}[/bold] host(s), "
        f"[bold]{open_port_count}[/bold] open port(s)"
    )
    _print_consolidated_intel(responsive_hosts)

    if not responsive_hosts or open_port_count == 0:
        print_warning(
            "No live hosts with open ports were detected during discovery.",
            [
                "sudo ./start.sh -t 127.0.0.1",
                "sudo ./start.sh -t 192.168.1.0/28",
            ],
        )

    # ── Stage 3: matching ────────────────────────────────────────────────
    try:
        modules = _load_modules(
            args.modules_file, msf_path=msf_path, ruby_exec=ruby_exec
        )
    except Exception as exc:
        session.record_error(f"Module discovery failed: {exc}")
        console.print(f"[err]✖ Module discovery failed: {exc}", style="bold red")
        report_path = session.save_report(
            report_dir, include_nvd=pipeline_cfg.include_nvd_in_report
        )
        console.print(f"\n[ok]✔ Partial session report saved to[/ok] {report_path}")
        return 4

    try:
        module_metadata = discover_msf_module_metadata(modules, msf_path=msf_path)
    except Exception as exc:
        session.record_error(f"Module metadata discovery failed: {exc}")
        console.print(
            f"[warn]⚠ Module metadata discovery failed: {exc}; "
            "continuing without metadata.",
            style="bold yellow",
        )
        module_metadata = {}

    console.print(
        f"[dim]Loaded local metadata for {len(module_metadata)}/{len(modules)} Metasploit modules.[/dim]"
    )

    matcher = StrictCandidateMatcher(
        max_candidates_per_port=pipeline_cfg.max_candidates_per_port,
        min_score=pipeline_cfg.min_score,
    )
    all_services = [
        (host, svc)
        for host in responsive_hosts
        for svc in host.ports.values()
        if svc.state == "open"
    ]

    candidates: list[CandidateModule] = []
    with stage3_matching(len(all_services)) as (prog, task):
        for host, svc in all_services:
            prog.update(
                task,
                detail=f"{host.ip}:{svc.port} — {len(modules)} modules",
            )
            try:
                matched = matcher.match_port(
                    host, svc, modules, module_metadata=module_metadata
                )
            except Exception as exc:
                session.record_error(
                    f"Matcher failed for {host.ip}:{svc.port}: {exc}"
                )
                prog.advance(task)
                continue
            candidates.extend(matched)
            prog.advance(task)
        prog.update(task, detail=f"{len(candidates)} candidate(s) found")

    # --min-score is enforced inside the matcher; this is a belt-and-braces filter
    if pipeline_cfg.min_score > 0:
        candidates = [c for c in candidates if c.score >= pipeline_cfg.min_score]

    for cand in candidates:
        session.add_candidate(cand)

    if open_port_count > 0 and not candidates:
        print_warning(
            f"No exploit candidates met --min-score ({pipeline_cfg.min_score}) for the discovered services.",
            [
                "sudo ./start.sh -t 41.70.89.13 --min-score 20",
                "sudo ./start.sh -t 41.70.89.13 --dry-run",
            ],
        )

    _print_candidates(candidates)

    # ── Stage 4: verification + authorization + execution ────────────────
    msf = MetasploitRunner(
        msf_path=msf_path,
        ruby_exec=ruby_exec,
        workspace=workspace,
        lhost=lhost,
        lport=lport,
        use_sudo=use_sudo,
    )

    if not args.dry_run:
        ok, detail = msf.preflight_check()
        if not ok:
            session.record_error(f"Metasploit preflight check failed: {detail}")
            print_warning(
                f"Metasploit preflight check failed: {detail}",
                [
                    "sudo ./start.sh -t 127.0.0.1 --dry-run",
                    "sudo ./start.sh -t 127.0.0.1 --msf-path /usr/bin/msfconsole",
                ],
            )
            report_path = session.save_report(
                report_dir, include_nvd=pipeline_cfg.include_nvd_in_report
            )
            console.print(f"\n[ok]✔ Partial session report saved to[/ok] {report_path}")
            return 3
        console.print(f"[ok][4/4] msfconsole ready:[/ok] {detail}")

    host_by_ip = {h.ip: h for h in responsive_hosts}
    svc_by_key: dict[tuple[str, int, str], PortService] = {}
    for h in responsive_hosts:
        for s in h.ports.values():
            svc_by_key[(h.ip, s.port, s.protocol)] = s

    verdicts: list[VerificationVerdict] = []
    with stage4_verification(len(candidates)) as (prog, task):
        for cand in candidates:
            prog.update(
                task, detail=f"{cand.target_ip}:{cand.port} → {cand.module}"
            )
            target = host_by_ip.get(cand.target_ip)
            service = svc_by_key.get((cand.target_ip, cand.port, cand.protocol))

            if target is None or service is None:
                verdict = VerificationVerdict(
                    candidate=cand,
                    status=VerdictStatus.INCONCLUSIVE,
                    method="missing_service_context",
                    confidence=VerdictConfidence.LOW,
                    summary=(
                        f"Candidate {cand.module} for "
                        f"{cand.target_ip}:{cand.port}/{cand.protocol} has no live "
                        "service context (port closed or host missing)."
                    ),
                )
            else:
                try:
                    verdict = msf.verify_candidate(
                        candidate=cand,
                        target=target,
                        service=service,
                        dry_run=args.dry_run,
                    )
                except Exception as exc:
                    verdict = VerificationVerdict(
                        candidate=cand,
                        status=VerdictStatus.INCONCLUSIVE,
                        method="verify_exception",
                        confidence=VerdictConfidence.LOW,
                        summary=f"Verification raised: {exc}",
                        evidence=[str(exc)],
                    )
                    session.record_error(
                        f"verify_candidate failed for {cand.module}: {exc}"
                    )

            status_val = (
                verdict.status.value
                if isinstance(verdict.status, VerdictStatus)
                else str(verdict.status)
            )
            prog.update(
                task, detail=f"{cand.target_ip}:{cand.port} → {status_val}"
            )
            prog.advance(task)
            verdicts.append(verdict)
            session.add_verdict(verdict)

    _print_verdicts(verdicts)

    authorized = select_authorized_verdicts(
        verdicts,
        config=PipelineConfig(
            dry_run=args.dry_run,
            non_interactive=args.yes,
        ),
    )

    for verdict in authorized:
        try:
            exec_result = msf.execute_authorized_exploit(
                verdict=verdict, dry_run=args.dry_run
            )
        except Exception as exc:
            exec_result = {
                "module": verdict.candidate.module,
                "target_ip": verdict.candidate.target_ip,
                "port": verdict.candidate.port,
                "protocol": verdict.candidate.protocol,
                "error": str(exc),
            }
            session.record_error(
                f"execute_authorized_exploit failed for "
                f"{verdict.candidate.module}: {exc}"
            )
            console.print(
                f"[err]✖ Execution failed for {verdict.candidate.module}: {exc}",
                style="bold red",
            )
        session.add_execution(exec_result)

    report_path = session.save_report(
        report_dir, include_nvd=pipeline_cfg.include_nvd_in_report
    )
    console.print(f"\n[ok]✔ Session report saved to[/ok] {report_path}")
    return 0


# ── entrypoint ─────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    # Session holder so a Ctrl-C or unhandled exception still writes partial state.
    _session_holder: dict[str, Any] = {"session": None, "report_dir": None}

    def _ensure_report() -> None:
        sess = _session_holder.get("session")
        out = _session_holder.get("report_dir")
        if sess is None or out is None:
            return
        if not sess.candidates and not sess.verdicts and not sess.targets:
            return
        try:
            path = sess.save_report(out)
            console.print(
                f"\n[ok]✔ Partial session report saved to[/ok] {path}"
            )
        except Exception as exc:
            console.print(
                f"[err]✖ Could not write partial report: {exc}",
                style="bold red",
            )

    try:
        args = parse_args(argv)
        # Wrap run_pipeline so _session_holder can be updated once it's created.
        # run_pipeline returns int; we poll for the session lazily by re-importing
        # core.state (create_session_state registers into _session_holder via an
        # attribute on the module — simpler: use a callback).
        import core.state as _state_mod

        original_create = _state_mod.create_session_state

        def _create_and_register(config: PipelineConfig) -> RunSessionState:
            sess = original_create(config)
            _session_holder["session"] = sess
            _session_holder["report_dir"] = resolve_output_dir(config)
            return sess

        _state_mod.create_session_state = _create_and_register

        # autosploit imported create_session_state directly — patch that too.
        try:
            import autosploit as _self_mod  # type: ignore
            _self_mod.create_session_state = _create_and_register
        except Exception:
            pass

        try:
            return run_pipeline(args)
        finally:
            _ensure_report()

    except KeyboardInterrupt:
        console.print(
            "\nInterrupted by user (Ctrl+C). Shutting down cleanly.",
            style="bold yellow",
        )
        return 130
    except Exception as exc:
        console.print(f"\nAutoSploit stopped safely: {exc}", style="bold red")
        if os.environ.get("AUTOSPLOIT_DEBUG", "").lower() in {"1", "true", "yes"}:
            traceback.print_exc(file=sys.stderr)
        else:
            console.print(
                "Set AUTOSPLOIT_DEBUG=1 to display the traceback.", style="dim"
            )
        _ensure_report()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())