"""CLI entrypoint and 4-stage orchestrator for AutoSploit v2."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys
import traceback
from pathlib import Path
from typing import Any
from rich.text import Text

from core.auth import authorize_scan, select_authorized_verdicts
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
from intel.nvd_client import NvdClient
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
    targets.add_argument(
        "--scan-profile", choices=("quick", "standard", "thorough"),
        default="standard",
        help=(
            "Nmap depth: quick checks top 100 ports, standard checks top 1000, "
            "thorough checks all TCP ports with longer timeouts."
        ),
    )
    targets.add_argument(
        "--vuln-checks", action="store_true",
        help=(
            "Run a small allowlist of service-specific Nmap vulnerability checks "
            "when product clues match; these are active probes."
        ),
    )
    os_scan = targets.add_mutually_exclusive_group()
    os_scan.add_argument(
        "--os-detection", dest="os_detection", action="store_true", default=True,
        help="Run Nmap OS fingerprinting during deep probes (default).",
    )
    os_scan.add_argument(
        "--no-os-detection", dest="os_detection", action="store_false",
        help="Skip Nmap OS fingerprinting during deep probes.",
    )
    targets.add_argument(
        "--udp-scan", action="store_true",
        help="Also scan Nmap's top 50 UDP ports and identify responsive UDP services (slower).",
    )
    targets.add_argument(
        "--aggressive-scan", action="store_true",
        help="Use Nmap -A for service/version detection, default scripts, OS detection, and traceroute.",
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
        "--lport", type=int, default=None,
        help="Local listener port (default: 4444).",
    )
    msf.add_argument(
        "--msf-option", action="append", default=[], metavar="NAME=VALUE",
        help="Set a Metasploit module option for every applicable module (repeatable).",
    )
    msf.add_argument(
        "--msf-module-option", action="append", default=[],
        metavar="MODULE:NAME=VALUE",
        help="Set an option for one Metasploit module only (repeatable).",
    )
    msf.add_argument(
        "--msf-auxiliary-checks", action="store_true",
        help=(
            "Opt in to targeted SMB MS17-010, RDP BlueKeep, and SMTP NTLM-domain "
            "checks after service discovery."
        ),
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


def _build_msf_search_queries(targets: list[HostTarget]) -> list[str]:
    """Build bounded native Metasploit search queries from discovered evidence."""
    cve_queries: list[str] = []
    platform_queries: list[str] = []
    product_queries: list[str] = []
    cve_re = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
    seen_platforms: set[str] = set()
    for target in targets:
        platform = ""
        os_text = target.os_name.lower()
        if "windows" in os_text:
            platform = "windows"
        elif "linux" in os_text:
            platform = "linux"
        elif any(token in os_text for token in ("mac os", "macos", "darwin")):
            platform = "osx"
        elif "bsd" in os_text:
            platform = "bsd"
        elif any(token in os_text for token in ("solaris", "sunos")):
            platform = "solaris"
        elif "aix" in os_text:
            platform = "aix"
        if platform and platform not in seen_platforms:
            seen_platforms.add(platform)
            platform_queries.append(f"type:exploit platform:{platform}")

        for service in target.ports.values():
            if service.state != "open":
                continue
            observed_cves = list(service.nse_cves)
            observed_cves.extend(
                clue.value for clue in service.clues if clue.kind.lower() == "cve"
            )
            observed_cves.extend(
                clue.value for clue in target.clues if clue.kind.lower() == "cve"
            )
            for cve in dict.fromkeys(str(value).upper() for value in observed_cves):
                if cve_re.fullmatch(cve):
                    cve_queries.append(f"cve:{cve.removeprefix('CVE-')} type:exploit")

            identity = " ".join((service.product, service.service_name))
            tokens = [
                token.lower() for token in re.findall(r"[A-Za-z][A-Za-z0-9_.+-]*", identity)
                if len(token) >= 3 and token.lower() not in {"server", "service", "unknown"}
            ]
            for token in dict.fromkeys(tokens[:2]):
                terms = [f"name:{token}", "type:exploit"]
                if platform:
                    terms.append(f"platform:{platform}")
                product_queries.append(" ".join(terms))

    return list(dict.fromkeys(cve_queries + platform_queries + product_queries))[:50]


# ── table printers ─────────────────────────────────────────────────────────

def _print_consolidated_intel(targets: list[HostTarget]) -> None:
    print_intel_table(targets)


def _print_candidates(candidates: list[CandidateModule]) -> None:
    print_candidates_table(candidates)


def _print_verdicts(verdicts: list[VerificationVerdict]) -> None:
    print_verdicts_table(verdicts)


def _print_report_paths(report_path: Path, partial: bool = False) -> None:
    label = "Partial session reports" if partial else "Session reports"
    console.print(f"\n[ok]✔ {label} saved:[/ok]")
    console.print(f"  JSON: {report_path}")
    pdf_path = report_path.with_suffix(".pdf")
    if pdf_path.exists():
        console.print(f"  PDF:  {pdf_path}")
    else:
        console.print("  PDF:  unavailable; install dependencies with `pip install -r requirements.txt`")


def _prompt_required_msf_options(
    candidate: CandidateModule,
    required_options: list[tuple[str, str]],
) -> dict[str, str]:
    """Explain and collect missing Metasploit settings from an interactive analyst."""
    console.print(Text(
        f"\n{candidate.module} on {candidate.target_ip}:{candidate.port} "
        "requires additional settings before its check can run."
    ))
    console.print(Text("Enter a value for each required option, or leave it blank to skip."))
    values: dict[str, str] = {}
    for name, description in required_options:
        sensitive = any(
            token in name.upper()
            for token in ("PASS", "TOKEN", "SECRET", "API_KEY", "CREDENTIAL", "AUTH")
        )
        console.print(Text(f"{name}: {description}" if description else name))
        if sensitive:
            console.print(Text("Input is hidden while you type; press Enter to submit."))
        prompt = f"Value for {name} (leave blank to skip): "
        try:
            value = (getpass.getpass(prompt) if sensitive else input(prompt)).strip()
        except EOFError:
            console.print(
                f"[warn]No terminal input was available; {name} was left unset. "
                "This check will be skipped if the option remains required.[/warn]"
            )
            break
        if value:
            values[name] = value
    return values


def _run_auxiliary_enrichment(
    msf: MetasploitRunner,
    targets: list[HostTarget],
    session: RunSessionState,
) -> None:
    """Run only the explicitly opted-in, service-scoped Metasploit probes."""
    from core.models import Clue, ServiceFamily

    for target in targets:
        open_services = [svc for svc in target.ports.values() if svc.state == "open"]
        plan: list[tuple[str, PortService]] = []

        smb_services = sorted(
            (
                svc for svc in open_services
                if svc.family == ServiceFamily.SMB and svc.port in (139, 445)
            ),
            key=lambda svc: (svc.port != 445, svc.port),
        )
        if smb_services:
            plan.append(("auxiliary/scanner/smb/smb_ms17_010", smb_services[0]))

        rdp_services = [
            svc for svc in open_services
            if svc.family == ServiceFamily.REMOTE_ACCESS and svc.port == 3389
        ]
        if rdp_services:
            plan.append(("auxiliary/scanner/rdp/cve_2019_0708_bluekeep", rdp_services[0]))

        smtp_services = sorted(
            (
                svc for svc in open_services
                if svc.family == ServiceFamily.MAIL
                and (svc.port in (25, 465, 587, 2525) or "smtp" in svc.service_name.lower())
            ),
            key=lambda svc: ({25: 0, 587: 1, 465: 2, 2525: 3}.get(svc.port, 4), svc.port),
        )
        if smtp_services:
            plan.append(("auxiliary/scanner/smtp/smtp_ntlm_domain", smtp_services[0]))

        for module, svc in plan:
            console.print(
                f"[dim]Metasploit auxiliary check: {target.ip}:{svc.port} "
                f"({module})[/dim]"
            )
            output, returncode = msf.run_auxiliary_probe(
                module, target.ip, svc.port,
            )
            if returncode != 0:
                session.record_error(
                    f"Auxiliary check {module} failed for {target.ip}:{svc.port} "
                    f"(exit {returncode})."
                )
                continue

            lowered = output.lower()
            if module.endswith("smb_ms17_010") and "host is likely vulnerable to ms17-010" in lowered:
                cves = (
                    "CVE-2017-0143", "CVE-2017-0144", "CVE-2017-0145",
                    "CVE-2017-0146", "CVE-2017-0147", "CVE-2017-0148",
                )
                for cve in cves:
                    svc.add_clue(Clue(
                        source="metasploit_auxiliary",
                        kind="cve",
                        value=cve,
                        confidence=0.95,
                        metadata={"module": module},
                    ))
                console.print(f"[warn]MSF reports {target.ip}:{svc.port} likely vulnerable to MS17-010.[/warn]")
            elif module.endswith("cve_2019_0708_bluekeep") and "incorrectly-bound ms_t120 channel" in lowered:
                svc.add_clue(Clue(
                    source="metasploit_auxiliary",
                    kind="cve",
                    value="CVE-2019-0708",
                    confidence=0.95,
                    metadata={"module": module},
                ))
                console.print(f"[warn]MSF reports {target.ip}:{svc.port} vulnerable to BlueKeep.[/warn]")
            elif module.endswith("smtp_ntlm_domain"):
                match = re.search(r"\bDomain:\s*([^\s\r\n]+)", output, re.IGNORECASE)
                if match:
                    domain = match.group(1).strip()
                    target.clues.append(Clue(
                        source="metasploit_auxiliary",
                        kind="smtp_domain",
                        value=domain,
                        confidence=0.9,
                        metadata={"port": svc.port},
                    ))
                    svc.add_clue(Clue(
                        source="metasploit_auxiliary",
                        kind="smtp_domain",
                        value=domain,
                        confidence=0.9,
                    ))
                    console.print(f"[dim]SMTP advertised NTLM domain {domain} on {target.ip}:{svc.port}.[/dim]")


def _has_auxiliary_targets(targets: list[HostTarget]) -> bool:
    from core.models import ServiceFamily

    for target in targets:
        for svc in target.ports.values():
            if svc.state != "open" or svc.protocol != "tcp":
                continue
            if svc.family == ServiceFamily.SMB and svc.port in (139, 445):
                return True
            if svc.family == ServiceFamily.REMOTE_ACCESS and svc.port == 3389:
                return True
            if svc.family == ServiceFamily.MAIL and (
                svc.port in (25, 465, 587, 2525) or "smtp" in svc.service_name.lower()
            ):
                return True
    return False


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
    config_msf_options = cfg.get("msf_options") or {}
    if not isinstance(config_msf_options, dict):
        print_warning(
            "The 'msf_options' config value must be a JSON object.",
            ["Set it as {\"TARGETURI\": \"/\"} in config/defaults.json."],
        )
        return 2
    msf_options = {
        str(key).strip().upper(): str(value)
        for key, value in config_msf_options.items()
        if str(key).strip() and str(value).strip()
    }
    config_module_options = cfg.get("msf_module_options") or {}
    if not isinstance(config_module_options, dict):
        print_warning(
            "The 'msf_module_options' config value must map module paths to option objects.",
            ["See the msf_module_options example in config/defaults.json."],
        )
        return 2
    msf_module_options: dict[str, dict[str, str]] = {}
    for module_name, options in config_module_options.items():
        if not isinstance(options, dict):
            print_warning(
                f"Options for module '{module_name}' must be a JSON object.",
                ["Example: {\"exploit/multi/http/example\": {\"TARGETURI\": \"/\"}}"],
            )
            return 2
        msf_module_options[str(module_name).strip()] = {
            str(key).strip().upper(): str(value)
            for key, value in options.items()
            if str(key).strip() and str(value).strip()
        }
    for item in args.msf_option:
        if "=" not in item:
            print_warning(
                f"Invalid --msf-option '{item}'; expected NAME=VALUE.",
                ["sudo ./start.sh -t 127.0.0.1 --msf-option TARGETURI=/"],
            )
            return 2
        key, value = item.split("=", 1)
        if not key.strip() or not value.strip():
            print_warning(
                f"Invalid --msf-option '{item}'; both NAME and VALUE are required.",
                ["sudo ./start.sh -t 127.0.0.1 --msf-option TARGETURI=/"],
            )
            return 2
        msf_options[key.strip().upper()] = value.strip()
    for item in args.msf_module_option:
        if "=" not in item or ":" not in item.split("=", 1)[0]:
            print_warning(
                f"Invalid --msf-module-option '{item}'; expected MODULE:NAME=VALUE.",
                ["--msf-module-option exploit/multi/http/example:TARGETURI=/"],
            )
            return 2
        module_name, assignment = item.split(":", 1)
        key, value = assignment.split("=", 1)
        if not module_name.strip() or not key.strip() or not value.strip():
            print_warning(
                f"Invalid --msf-module-option '{item}'; module, name, and value are required.",
                ["--msf-module-option exploit/multi/http/example:TARGETURI=/"],
            )
            return 2
        msf_module_options.setdefault(module_name.strip(), {})[key.strip().upper()] = value.strip()
    use_sudo = bool(getattr(args, "sudo", False))

    pipeline_cfg = PipelineConfig(
        workspace=workspace,
        lhost=lhost,
        lport=lport,
        msf_options=msf_options,
        msf_module_options=msf_module_options,
        output_dir=args.report_dir or cfg.get("report_dir", ""),
        modules_file=args.modules_file or "",
        msf_path=msf_path,
        ruby_exec=ruby_exec,
        dry_run=args.dry_run,
        non_interactive=args.yes,
        include_nvd_in_report=bool(args.include_nvd),
        min_score=float(args.min_score),
        max_candidates_per_port=int(args.max_candidates_per_port),
        scan_profile=args.scan_profile,
        vuln_checks=bool(args.vuln_checks),
    )

    if not authorize_scan([target.ip for target in targets], pipeline_cfg):
        print_warning(
            "Active reconnaissance was not authorized; no network scan was started.",
            [
                "Re-run interactively and approve the in-scope target list.",
                "For an already authorized non-interactive run, pass -y.",
            ],
        )
        return 2

    session: RunSessionState = create_session_state(pipeline_cfg)
    report_dir = resolve_output_dir(pipeline_cfg)
    session.scan_scope = (
        f"requested TCP ports {args.ports}"
        if args.ports
        else {
            "quick": "top 100 TCP ports",
            "standard": "top 1000 TCP ports",
            "thorough": "all TCP ports",
        }[args.scan_profile]
    )
    if args.udp_scan:
        session.scan_scope += "; top 50 UDP ports"
    if args.aggressive_scan:
        session.scan_scope += "; aggressive Nmap service detection"
    session.record_scan_event(
        f"Scan profile={args.scan_profile}; scope={session.scan_scope}; "
        f"UDP scan={'enabled' if args.udp_scan else 'disabled'}; "
        f"aggressive scan={'enabled' if args.aggressive_scan else 'disabled'}; "
        f"targeted vulnerability checks={'enabled' if args.vuln_checks else 'disabled'}."
    )

    # ── Stage 1 & 2: discovery + deep probing ────────────────────────────
    scanner = IterativeNmapScanner()
    target_ips = [t.ip for t in targets]

    with stage1_discovery(len(targets)) as (prog, task):
        prog.update(task, detail=f"{len(targets)} target(s) queued")

        def _on_progress(msg: str) -> None:
            session.record_scan_event(msg)
            prog.update(task, detail=msg.strip())
            if msg.startswith(("[Nmap pass]", "[!]", "[1/4] Discovery completed", "[2/4] Deep probing")):
                console.print(f"[dim]{msg}[/dim]")

        targets_by_ip = scanner.run_pipeline(
            target_ips,
            on_progress=_on_progress,
            ports=args.ports,
            os_detection=args.os_detection,
            scan_profile=args.scan_profile,
            vuln_checks=bool(args.vuln_checks),
            udp_scan=bool(args.udp_scan),
            aggressive_scan=bool(args.aggressive_scan),
        )

    responsive_hosts = list(targets_by_ip.values())
    observed_cves = scanner.clue_engine.collect_all_cves(responsive_hosts)
    try:
        nvd_ttl_hours = max(0, int(cfg.get("nvd_cache_ttl_hours", 24)))
    except (TypeError, ValueError):
        nvd_ttl_hours = 24
    nvd = NvdClient(cache_ttl_hours=nvd_ttl_hours)
    if observed_cves:
        console.print(
            f"[dim]Looking up {len(observed_cves)} observed CVE(s) in NVD 2.0…[/dim]"
        )
        try:
            session.nvd_by_cve = nvd.get_cves_bulk(observed_cves)
            session.record_scan_event(
                f"NVD 2.0 enriched {len(session.nvd_by_cve)}/{len(observed_cves)} observed CVE(s)."
            )
            console.print(
                f"[dim]NVD 2.0 returned {len(session.nvd_by_cve)}/{len(observed_cves)} CVE record(s).[/dim]"
            )
        except Exception as exc:
            session.record_error(f"NVD CVE lookup failed: {exc}")
            console.print(f"[warn]NVD CVE lookup failed: {exc}[/warn]")
    else:
        session.record_scan_event(
            "NVD CVE-ID lookup skipped because the scan had not yet observed CVEs; "
            "precise CPE lookups will still run when service versions are available."
        )

    from core.models import Clue

    cpe_services = [
        (host, service, cpe)
        for host in responsive_hosts
        for service in host.ports.values()
        for cpe in service.cpe
        if service.state == "open"
        and NvdClient.normalize_cpe_name(cpe)
    ]
    cpe_lookup_names = list(dict.fromkeys(
        NvdClient.normalize_cpe_name(cpe) for _host, _service, cpe in cpe_services
    ))
    cpe_cve_count = 0
    if cpe_lookup_names:
        console.print(
            f"[dim]Checking {len(cpe_lookup_names)} precise product/version CPE(s) in NVD…[/dim]"
        )
        cpe_results: dict[str, dict[str, dict[str, Any]]] = {}
        for cpe_name in cpe_lookup_names:
            try:
                cpe_results[cpe_name] = nvd.get_cves_for_cpe(cpe_name)
                session.nvd_by_cve.update(cpe_results[cpe_name])
            except Exception as exc:
                session.record_error(f"NVD CPE lookup failed for {cpe_name}: {exc}")
            if nvd.last_error:
                session.record_error(f"NVD CPE lookup failed for {cpe_name}: {nvd.last_error}")
                console.print(f"[warn]NVD lookup {cpe_name}: {nvd.last_error}[/warn]")
        for _host, service, raw_cpe in cpe_services:
            normalized_cpe = NvdClient.normalize_cpe_name(raw_cpe)
            for cve_id in cpe_results.get(normalized_cpe, {}):
                clue_count_before = len(service.clues)
                service.add_clue(Clue(
                    source="nvd_cpe",
                    kind="cve",
                    value=cve_id,
                    confidence=0.8,
                    metadata={"cpe": normalized_cpe},
                ))
                if len(service.clues) > clue_count_before:
                    cpe_cve_count += 1
        session.record_scan_event(
            f"NVD CPE lookup checked {len(cpe_lookup_names)} precise CPE(s); "
            f"attached {cpe_cve_count} CVE clue(s)."
        )
        console.print(
            f"[dim]NVD CPE lookup attached {cpe_cve_count} CVE clue(s).[/dim]"
        )

    hosts_with_open_ports = sum(
        any(svc.state == "open" for svc in host.ports.values())
        for host in responsive_hosts
    )
    for host in responsive_hosts:
        session.add_target(host)

    if args.msf_auxiliary_checks:
        if args.dry_run:
            session.record_scan_event("Metasploit auxiliary checks skipped because dry-run mode was selected.")
            console.print("[dim]Skipping Metasploit auxiliary checks in dry-run mode.[/dim]")
        elif not _has_auxiliary_targets(responsive_hosts):
            session.record_scan_event("Metasploit auxiliary checks skipped: no eligible SMB, RDP, or SMTP services were identified.")
            console.print("[dim]No eligible SMB, RDP, or SMTP services for auxiliary checks.[/dim]")
        else:
            auxiliary_msf = MetasploitRunner(
                msf_path=msf_path,
                ruby_exec=ruby_exec,
                workspace=workspace,
                lhost=lhost,
                lport=lport,
                msf_options=msf_options,
                msf_module_options=msf_module_options,
                use_sudo=use_sudo,
            )
            ready, detail = auxiliary_msf.preflight_check()
            if not ready:
                session.record_error(f"Auxiliary Metasploit preflight failed: {detail}")
                session.record_scan_event(f"Metasploit auxiliary checks skipped: {detail}")
                print_warning(
                    f"Skipping opt-in Metasploit auxiliary checks: {detail}",
                    ["Install Metasploit or pass --msf-path /path/to/msfconsole."],
                )
            else:
                console.print(f"[dim]Running allowlisted Metasploit checks ({detail}).[/dim]")
                _run_auxiliary_enrichment(auxiliary_msf, responsive_hosts, session)

    open_port_count = sum(
        1 for h in responsive_hosts for s in h.ports.values() if s.state == "open"
    )
    console.print(
        f"[ok]✔[/ok] Stage 1–2 complete: "
        f"[bold]{hosts_with_open_ports}[/bold] host(s) with open ports, "
        f"[bold]{open_port_count}[/bold] open port(s)"
    )
    _print_consolidated_intel(responsive_hosts)

    responsive_count = sum(host.reachability == "up" for host in responsive_hosts)
    if responsive_hosts and hosts_with_open_ports == 0 and responsive_count:
        scan_scope = f"requested ports {args.ports}" if args.ports else "the default top 1000 ports"
        console.print(
            f"[warn]Nmap reached {responsive_count} host(s), but found no open ports in {scan_scope}. "
            "The target may be online while the selected ports are closed or filtered.[/warn]"
        )
    elif responsive_hosts and hosts_with_open_ports == 0:
        console.print(
            "[warn]No targets responded to discovery probes. Targets may be down, filtered, or blocking probes.[/warn]"
        )
    elif not responsive_hosts:
        print_warning(
            "Nmap returned no host records for the supplied targets.",
            [
                "sudo ./start.sh -t 127.0.0.1",
                "sudo ./start.sh -t 192.168.1.0/28",
            ],
        )

    if open_port_count == 0:
        console.print(
            "[dim]Skipping module matching and Metasploit verification because no open services were found.[/dim]"
        )
        report_path = session.save_report(
            report_dir, include_nvd=pipeline_cfg.include_nvd_in_report
        )
        _print_report_paths(report_path)
        return 0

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
        _print_report_paths(report_path, partial=True)
        return 4

    search_queries = _build_msf_search_queries(responsive_hosts)
    searched_check_support: dict[str, str] = {}
    if search_queries:
        search_runner = MetasploitRunner(
            msf_path=msf_path,
            ruby_exec=ruby_exec,
            workspace=workspace,
            lhost=lhost,
            lport=lport,
            msf_options=msf_options,
            msf_module_options=msf_module_options,
            use_sudo=use_sudo,
        )
        searched_modules, searched_check_support, _search_output, search_code = (
            search_runner.search_exploit_modules(search_queries)
        )
        for query in search_queries:
            session.record_scan_event(f"Metasploit search query: {query}")
        for module_name in searched_modules:
            support = searched_check_support.get(module_name, "unknown")
            session.record_scan_event(
                f"Metasploit search result: {module_name}; check support={support}."
            )
        modules = sorted(set(modules).union(searched_modules))
        session.record_scan_event(
            f"Metasploit search ran {len(search_queries)} CVE/product query(s); "
            f"mapped {len(searched_modules)} exploit module(s)."
        )
        console.print(
            f"[dim]Metasploit search mapped {len(searched_modules)} exploit module(s) "
            f"from {len(search_queries)} CVE/product query(s).[/dim]"
        )
        if search_code != 0 and not searched_modules:
            session.record_error(
                "Metasploit search was unavailable or failed; continuing with locally discovered modules."
            )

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

    for module_name, check_support in searched_check_support.items():
        module_metadata.setdefault(module_name, {})["check_support"] = check_support

    console.print(
        f"[dim]Loaded local metadata for {len(module_metadata)}/{len(modules)} Metasploit modules "
        "(unchanged modules use the local cache).[/dim]"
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
                    host,
                    svc,
                    modules,
                    nvd_by_cve=session.nvd_by_cve,
                    module_metadata=module_metadata,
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
        detected_apps = [
            (host, svc, clue)
            for host in responsive_hosts
            for svc in host.ports.values()
            if svc.state == "open"
            for clue in svc.clues
            if clue.kind == "web_application"
        ]
        if detected_apps:
            names = ", ".join(dict.fromkeys(clue.value for _, _, clue in detected_apps))
            print_warning(
                f"Detected {names}, but no Metasploit candidate matched. "
                "No application-specific vulnerability checks ran; this is not a clean bill of health."
            )
        else:
            print_warning(
                f"No exploit candidates met --min-score ({pipeline_cfg.min_score}) for the discovered services.",
                [
                    "sudo ./start.sh -t 41.70.89.13 --min-score 20",
                    "sudo ./start.sh -t 41.70.89.13 --dry-run",
                ],
            )

    _print_candidates(candidates)

    if not candidates:
        session.record_scan_event(
            "Metasploit verification skipped because no candidate modules were produced."
        )
        console.print(
            "[dim]Skipping Metasploit verification because no candidates were produced.[/dim]"
        )
        report_path = session.save_report(
            report_dir, include_nvd=pipeline_cfg.include_nvd_in_report
        )
        _print_report_paths(report_path)
        return 0

    # ── Stage 4: verification + authorization + execution ────────────────
    stage4_progress_state: dict[str, Any] = {"progress": None}

    def _prompt_with_progress_paused(
        candidate: CandidateModule,
        required_options: list[tuple[str, str]],
    ) -> dict[str, str]:
        active_progress = stage4_progress_state.get("progress")
        if active_progress is not None:
            active_progress.stop()
        try:
            return _prompt_required_msf_options(candidate, required_options)
        finally:
            if active_progress is not None:
                active_progress.start()

    msf = MetasploitRunner(
        msf_path=msf_path,
        ruby_exec=ruby_exec,
        workspace=workspace,
        lhost=lhost,
        lport=lport,
        msf_options=msf_options,
        msf_module_options=msf_module_options,
        option_prompt=(
            _prompt_with_progress_paused
            if not args.yes and sys.stdin.isatty()
            else None
        ),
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
            _print_report_paths(report_path, partial=True)
            return 3
        console.print(f"[ok][4/4] msfconsole ready:[/ok] {detail}")

    host_by_ip = {h.ip: h for h in responsive_hosts}
    svc_by_key: dict[tuple[str, int, str], PortService] = {}
    for h in responsive_hosts:
        for s in h.ports.values():
            svc_by_key[(h.ip, s.port, s.protocol)] = s

    verdicts: list[VerificationVerdict] = []
    with stage4_verification(len(candidates)) as (prog, task):
        stage4_progress_state["progress"] = prog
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
                        nvd_by_cve=session.nvd_by_cve,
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
            session.record_scan_event(
                f"Metasploit verification {cand.target_ip}:{cand.port}/{cand.protocol} "
                f"{cand.module}: {status_val}; method={verdict.method}; {verdict.summary}"
            )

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
                verdict=verdict,
                dry_run=args.dry_run,
                target=host_by_ip.get(verdict.candidate.target_ip),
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
    _print_report_paths(report_path)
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
            _print_report_paths(path, partial=True)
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
