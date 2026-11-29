"""Iterative multi-pass Nmap runner: discovery -> grouped service narrowing -> follow-up."""

from __future__ import annotations

import shutil
import subprocess
import time
from typing import Callable, Iterable
from xml.etree import ElementTree

from core.models import Clue, HostTarget, PortService, ServiceFamily
from scanner.clue_engine import ClueEngine
from scanner.assessors.web import sample_http_behavior


# Narrowing pass scripts. http-enum / ssl-enum-ciphers / ftp-syst are moved
# to clue_engine follow-ups where they're gated on positive evidence.
SAFE_SERVICE_SCRIPTS: tuple[str, ...] = (
    "banner",
    "http-title",
    "http-headers",
    "ssh-hostkey",
)
MAX_DEEP_PROBE_PORTS = 64
SCAN_PROFILES: dict[str, dict[str, str | int]] = {
    "quick": {
        "port_scope": "--top-ports 100",
        "host_timeout": "2m",
        "script_timeout": "30s",
        "process_timeout": 180,
        "timing": "-T4",
    },
    "standard": {
        "port_scope": "--top-ports 1000",
        "host_timeout": "4m",
        "script_timeout": "60s",
        "process_timeout": 300,
        "timing": "-T4",
    },
    "thorough": {
        "port_scope": "-p-",
        "host_timeout": "20m",
        "script_timeout": "180s",
        "process_timeout": 1260,
        "timing": "-T3",
    },
}

ProgressCallback = Callable[[str], None]


_DEEP_PROBE_FAMILY_PRIORITY = {
    ServiceFamily.WEB: 8,
    ServiceFamily.SMB: 7,
    ServiceFamily.DATABASE: 7,
    ServiceFamily.MAIL: 7,
    ServiceFamily.REMOTE_ACCESS: 6,
    ServiceFamily.SSH: 5,
    ServiceFamily.FTP: 5,
    ServiceFamily.LDAP: 4,
    ServiceFamily.DNS: 4,
    ServiceFamily.NTP: 3,
    ServiceFamily.OTHER: 0,
}


def _deep_probe_priority(svc: PortService) -> tuple[int, int, int, int, int]:
    """Prefer ports with concrete identity and higher-value service clues."""
    return (
        -int(bool(svc.cpe)),
        -int(bool(svc.version)),
        -int(bool(svc.product)),
        -_DEEP_PROBE_FAMILY_PRIORITY.get(svc.family, 0),
        svc.port,
    )


def find_nmap_binary(custom_path: str = "") -> str:
    """Locate an executable nmap binary."""
    if custom_path:
        found = shutil.which(custom_path) if "/" not in custom_path else custom_path
        if found:
            return found
    found = shutil.which("nmap")
    if found:
        return found
    for fallback in ("/usr/bin/nmap", "/usr/local/bin/nmap"):
        if shutil.which(fallback):
            return fallback
    raise FileNotFoundError("nmap binary not found in PATH")


def parse_nmap_xml(
    xml_text: str,
    existing_targets: dict[str, HostTarget] | None = None,
) -> dict[str, HostTarget]:
    """Parse Nmap XML output into HostTarget and PortService models."""
    targets: dict[str, HostTarget] = dict(existing_targets or {})
    if not xml_text or not xml_text.strip():
        return targets

    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError:
        raise

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        host_state = (status_el.get("state") or "unknown").lower() if status_el is not None else "unknown"

        ip = ""
        for addr_el in host_el.findall("address"):
            addr_type = (addr_el.get("addrtype") or "").lower()
            if addr_type in ("ipv4", "ipv6"):
                ip = (addr_el.get("addr") or "").strip()
                break
        if not ip:
            continue

        target = targets.setdefault(ip, HostTarget(ip=ip))
        target.reachability = "up" if host_state == "up" else "down" if host_state == "down" else target.reachability
        if target.reachability == "down":
            continue

        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None and not target.hostname:
            hn_el = hostnames_el.find("hostname")
            if hn_el is not None and hn_el.get("name"):
                target.hostname = hn_el.get("name", "").strip()

        os_el = host_el.find("os")
        if os_el is not None:
            best_acc = -1
            best_name = ""
            best_arch_acc = -1
            best_arch = ""
            for osmatch in os_el.findall("osmatch"):
                name = (osmatch.get("name") or "").strip()
                try:
                    acc = int(osmatch.get("accuracy") or "0")
                except ValueError:
                    acc = 0
                if name and acc > best_acc:
                    best_acc = acc
                    best_name = name

                for osclass in osmatch.findall("osclass"):
                    arch = (osclass.get("arch") or "").strip().lower()
                    try:
                        arch_acc = int(
                            osclass.get("accuracy") or osmatch.get("accuracy") or "0"
                        )
                    except ValueError:
                        arch_acc = 0
                    if arch and arch_acc > best_arch_acc:
                        best_arch_acc = arch_acc
                        best_arch = arch
                    for cpe_el in osclass.findall("cpe"):
                        cpe = (cpe_el.text or "").strip()
                        if cpe and cpe not in target.os_cpes:
                            target.os_cpes.append(cpe)

            if best_name and best_acc >= target.os_accuracy:
                target.os_name = best_name
                target.os_accuracy = best_acc
            # Strictly greater so a later lower-confidence arch guess cannot
            # regress a first-pass high-confidence value on ties.
            if best_arch and best_arch_acc > target.architecture_accuracy:
                target.architecture = best_arch
                target.architecture_accuracy = best_arch_acc
            for cpe in target.os_cpes:
                if cpe.startswith("cpe:2.3:"):
                    parts = cpe.split(":")[2:]
                elif cpe.startswith("cpe:/"):
                    parts = cpe[5:].split(":")
                else:
                    parts = []
                if len(parts) >= 4 and parts[0] == "o" and parts[3] not in {"", "*", "-"}:
                    target.os_version = parts[3]
                    break

        ports_el = host_el.find("ports")
        if ports_el is None:
            continue

        for port_el in ports_el.findall("port"):
            proto = (port_el.get("protocol") or "tcp").lower()
            try:
                port_num = int(port_el.get("portid") or "0")
            except ValueError:
                continue
            if port_num <= 0:
                continue

            state_el = port_el.find("state")
            state = (
                (state_el.get("state") or "unknown").lower()
                if state_el is not None
                else "unknown"
            )

            svc = target.get_or_create_port(port_num, proto)
            svc.state = state
            if state != "open":
                continue

            service_el = port_el.find("service")
            if service_el is not None:
                svc.service_name = (service_el.get("name") or svc.service_name).strip()
                svc.product = (service_el.get("product") or svc.product).strip()
                svc.version = (service_el.get("version") or svc.version).strip()
                svc.extrainfo = (service_el.get("extrainfo") or svc.extrainfo).strip()

                for cpe_el in service_el.findall("cpe"):
                    cpe_str = (cpe_el.text or "").strip()
                    if cpe_str and cpe_str not in svc.cpe:
                        svc.cpe.append(cpe_str)

            for script_el in port_el.findall("script"):
                script_id = (script_el.get("id") or "").strip()
                output = script_el.get("output") or ""
                if script_id:
                    svc.nse_scripts[script_id] = output

    return targets


def targets_from_report(report: dict[str, object]) -> dict[str, HostTarget]:
    """Restore discovered hosts/services from a prior AutoSploit JSON report."""
    raw_targets = report.get("targets", {})
    if not isinstance(raw_targets, dict):
        raise ValueError("resume report has no valid targets object")
    restored: dict[str, HostTarget] = {}
    for ip, raw_host in raw_targets.items():
        if not isinstance(raw_host, dict):
            continue
        host = HostTarget(
            ip=str(raw_host.get("ip") or ip),
            reachability=str(raw_host.get("reachability") or "unknown"),
            hostname=str(raw_host.get("hostname") or ""),
            os_name=str(raw_host.get("os_name") or ""),
            os_accuracy=int(raw_host.get("os_accuracy") or 0),
            architecture=str(raw_host.get("architecture") or ""),
            architecture_accuracy=int(raw_host.get("architecture_accuracy") or 0),
            os_version=str(raw_host.get("os_version") or ""),
            os_cpes=[str(cpe) for cpe in raw_host.get("os_cpes", []) if str(cpe)],
        )
        for item in raw_host.get("clues", []):
            if isinstance(item, dict):
                host.clues.append(Clue(**{k: v for k, v in item.items() if k in Clue.__dataclass_fields__}))
        raw_ports = raw_host.get("ports", {})
        if isinstance(raw_ports, dict):
            for raw_service in raw_ports.values():
                if not isinstance(raw_service, dict):
                    continue
                service = PortService(
                    port=int(raw_service.get("port") or 0),
                    protocol=str(raw_service.get("protocol") or "tcp"),
                    state=str(raw_service.get("state") or "unknown"),
                    service_name=str(raw_service.get("service_name") or ""),
                    product=str(raw_service.get("product") or ""),
                    version=str(raw_service.get("version") or ""),
                    extrainfo=str(raw_service.get("extrainfo") or ""),
                    cpe=list(raw_service.get("cpe") or []),
                    nse_scripts=dict(raw_service.get("nse_scripts") or {}),
                    nse_cves=list(raw_service.get("nse_cves") or []),
                    follow_up_ran=False,
                )
                family = raw_service.get("family")
                try:
                    service.family = ServiceFamily(str(family))
                except ValueError:
                    service.family = ServiceFamily.OTHER
                for item in raw_service.get("clues", []):
                    if isinstance(item, dict):
                        service.clues.append(Clue(**{k: v for k, v in item.items() if k in Clue.__dataclass_fields__}))
                if isinstance(raw_service.get("assessments"), list):
                    service.assessments = [
                        item for item in raw_service["assessments"]
                        if isinstance(item, dict)
                    ]
                if service.port:
                    host.ports[host.port_key(service.port, service.protocol)] = service
        restored[host.ip] = host
    if not restored:
        raise ValueError("resume report contains no restorable targets")
    return restored


def _record_vuln_check_coverage(
    service: PortService,
    target_ip: str,
    status: str,
    reason: str,
) -> None:
    service.assessments.append({
        "findings": [],
        "coverage": [{
            "check": "targeted_nse_vulnerability_check",
            "status": status,
            "source": "nmap",
            "target": target_ip,
            "service": f"{service.port}/{service.protocol}",
            "reason": reason,
        }],
    })


class IterativeNmapScanner:
    """Executes discovery, grouped service narrowing, and clue-driven follow-ups."""

    def __init__(
        self,
        nmap_path: str = "",
        clue_engine: ClueEngine | None = None,
        timeout: int = 300,
        runner: Callable[[list[str], int], subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self.nmap_path = (
            find_nmap_binary(nmap_path) if not runner else (nmap_path or "nmap")
        )
        self.clue_engine = clue_engine or ClueEngine()
        self.timeout = timeout
        self._runner = runner or self._default_run
        self._deadline: float | None = None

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

    def _run_xml(
        self,
        target_ips: list[str],
        extra_args: list[str],
        on_progress: ProgressCallback | None = None,
        stage: str = "Nmap scan",
    ) -> str:
        """Run one Nmap pass; report timeouts without aborting the overall pipeline."""
        if not target_ips:
            return ""
        if self._deadline is not None:
            remaining = self._deadline - time.perf_counter()
            if remaining <= 0:
                if on_progress:
                    on_progress(f"[!] {stage} skipped_budget: assessment time budget exhausted.")
                return ""
            timeout = max(1, min(self.timeout, int(remaining)))
        else:
            timeout = self.timeout
        cmd = [self.nmap_path, *extra_args, "-oX", "-", *target_ips]
        started = time.perf_counter()
        try:
            proc = self._runner(cmd, timeout)
        except subprocess.TimeoutExpired:
            if on_progress:
                on_progress(
                    f"[!] {stage} timed out after {self.timeout}s; "
                    "this pass is incomplete and its results are not used."
                )
            return ""
        except (OSError, subprocess.SubprocessError) as exc:
            if on_progress:
                on_progress(f"[!] {stage} could not run: {exc}. Skipping this pass.")
            return ""

        if proc.returncode != 0 and on_progress:
            detail = (proc.stderr or "").strip().splitlines()
            reason = detail[-1] if detail else f"exit status {proc.returncode}"
            on_progress(f"[!] {stage} returned {proc.returncode}: {reason}")

        elapsed = time.perf_counter() - started
        if on_progress:
            on_progress(f"[Nmap pass] {stage} took {elapsed:.1f}s.")

        return proc.stdout or ""

    @staticmethod
    def _parse_pass(
        xml_text: str,
        existing_targets: dict[str, HostTarget] | None = None,
        on_progress: ProgressCallback | None = None,
        stage: str = "Nmap scan",
    ) -> dict[str, HostTarget]:
        """Parse one pass without allowing malformed/incomplete XML to abort the run."""
        try:
            return parse_nmap_xml(xml_text, existing_targets=existing_targets)
        except ElementTree.ParseError as exc:
            if on_progress:
                on_progress(
                    f"[!] {stage} returned invalid or incomplete XML ({exc}); skipping its results."
                )
            return existing_targets if existing_targets is not None else {}

    def run_pipeline(
        self,
        target_ips: Iterable[str],
        on_progress: ProgressCallback | None = None,
        ports: str | None = None,
        os_detection: bool = True,
        scan_profile: str = "standard",
        vuln_checks: bool = False,
        udp_scan: bool = False,
        aggressive_scan: bool = False,
        time_budget_seconds: int | None = None,
        resume_targets: dict[str, HostTarget] | None = None,
        http_sampling: bool = False,
        origin_url: str = "",
    ) -> dict[str, HostTarget]:
        """Run Stage 1 discovery/grouping and Stage 2 scoped narrowing + follow-ups."""
        ips = [ip.strip() for ip in target_ips if ip and ip.strip()]
        if resume_targets:
            ips = list(resume_targets)
        if not ips:
            return {}

        profile_name = scan_profile if scan_profile in SCAN_PROFILES else "standard"
        profile = SCAN_PROFILES[profile_name]
        self.timeout = int(profile["process_timeout"])
        self._deadline = (
            time.perf_counter() + max(1, time_budget_seconds)
            if time_budget_seconds is not None else None
        )

        def emit(msg: str) -> None:
            if on_progress:
                on_progress(msg)

        # ── Stage 1: discovery ────────────────────────────────────────────
        discovery_started = time.perf_counter()
        if resume_targets:
            targets = resume_targets
            ips = list(targets)
            emit(f"[1/4] Resuming from saved discovery for {len(ips)} target(s); initial port sweep skipped.")
        else:
            targets = {}
        if not resume_targets:
            emit(
                f"[1/4] Discovering live hosts & open ports across {len(ips)} target(s) "
                f"(profile={profile_name}, host timeout={profile['host_timeout']}, "
                f"pass timeout={self.timeout}s)..."
            )
            discovery_args = [str(profile["timing"]), "--host-timeout", str(profile["host_timeout"]), "--open"]
            if ports:
                discovery_args.extend(["-p", ports])
            elif profile_name == "thorough":
                discovery_args.append("-p-")
            elif profile_name == "quick":
                discovery_args.extend(["--top-ports", "100"])
            else:
                discovery_args.extend(["--top-ports", "1000"])

            disc_xml = self._run_xml(
                ips, discovery_args,
                on_progress=on_progress, stage="Host discovery",
            )
            try:
                discovery_root = ElementTree.fromstring(disc_xml) if disc_xml.strip() else None
            except ElementTree.ParseError:
                targets = self._parse_pass(
                    disc_xml, on_progress=on_progress, stage="Host discovery",
                )
            else:
                if discovery_root is None or discovery_root.tag != "nmaprun":
                    targets = {}
                else:
                    targets = {ip: HostTarget(ip=ip) for ip in ips}
                    targets = self._parse_pass(
                        disc_xml, existing_targets=targets,
                        on_progress=on_progress, stage="Host discovery",
                    )
            for target in targets.values():
                if target.reachability == "unknown":
                    target.reachability = "no_response"

        # UDP is a separate, explicitly enabled pass because even a small UDP
        # sweep can take substantially longer than TCP discovery. Keep it in
        # the same host model so later reporting and service matching see it.
        if udp_scan:
            emit("[1/4] Scanning the top 50 UDP ports (this may take several minutes)...")
            udp_args = [
                str(profile["timing"]), "-sU", "-sV", "--top-ports", "50",
                "--host-timeout", str(profile["host_timeout"]), "--open",
                "--script-timeout", str(profile["script_timeout"]),
            ]
            udp_xml = self._run_xml(
                ips, udp_args, on_progress=on_progress,
                stage="Top 50 UDP service scan",
            )
            targets = self._parse_pass(
                udp_xml, existing_targets=targets, on_progress=on_progress,
                stage="Top 50 UDP service scan",
            )
            for target in targets.values():
                for svc in target.ports.values():
                    if svc.protocol == "udp" and svc.state in ("open", "open|filtered"):
                        self.clue_engine.ingest_port_service(
                            target, svc, source="nmap_udp_sv",
                        )
            udp_open_count = sum(
                1 for host in targets.values()
                for svc in host.ports.values()
                if svc.protocol == "udp" and svc.state in ("open", "open|filtered")
            )
            emit(f"[1/4] UDP scan identified {udp_open_count} open or open|filtered port(s).")

        for target in targets.values():
            for svc in target.ports.values():
                self.clue_engine.ingest_port_service(
                    target, svc, source="nmap_discovery",
                )
                if http_sampling and svc.state == "open" and svc.family == ServiceFamily.WEB:
                    result = sample_http_behavior(
                        target.ip,
                        svc,
                        timeout_seconds=3.0,
                        origin_url=origin_url,
                    )
                    payload = result.to_dict()
                    svc.assessments.append(payload)
                    for clue in result.evidence:
                        svc.add_clue(clue)

        open_count = sum(
            1 for t in targets.values() for s in t.ports.values() if s.state == "open"
        )
        responsive_count = sum(t.reachability == "up" for t in targets.values())
        no_response_count = sum(t.reachability != "up" for t in targets.values())
        emit(f"[1/4] Found {responsive_count} responsive host(s) with {open_count} open port(s).")
        for target in targets.values():
            if target.reachability == "down":
                emit(f"[!] {target.ip}: Nmap reports the host is down.")
            elif target.reachability == "no_response":
                emit(f"[!] {target.ip}: no response to discovery probes; host may be down, filtered, or blocking probes.")
        if no_response_count and responsive_count == 0:
            emit("[!] No targets responded. Check that the hosts are online, the target addresses are correct, and the scan is allowed through the network path.")
        emit(f"[1/4] Discovery completed in {time.perf_counter() - discovery_started:.1f}s.")

        # ── Stage 2: narrowing + follow-ups ───────────────────────────────
        probing_started = time.perf_counter()
        for ip, target in targets.items():
            if self._deadline is not None and time.perf_counter() >= self._deadline:
                emit(f"[!] Deep-probing {ip} skipped_budget: assessment time budget exhausted.")
                if vuln_checks:
                    for service in target.ports.values():
                        if service.state == "open" and service.protocol == "tcp":
                            _record_vuln_check_coverage(
                                service, ip, "skipped_budget",
                                "The assessment time budget expired before this check ran.",
                            )
                continue
            open_services = [
                s for s in target.ports.values()
                if s.state == "open" and s.protocol == "tcp"
            ]
            open_ports = sorted({str(s.port) for s in open_services}, key=int)
            if not open_ports:
                if vuln_checks:
                    emit(f"[2/4] {ip}: targeted vulnerability checks skipped; no open ports were found.")
                continue

            if len(open_ports) > 200:
                emit(f"[!] {ip}: {len(open_ports)} open ports — host likely "
                     "firewalled/tarpitted; skipping deep-probe.")
                if vuln_checks:
                    emit(f"[!] {ip}: targeted vulnerability checks skipped because the open-port results are noisy.")
                    for service in open_services:
                        _record_vuln_check_coverage(
                            service, ip, "incomplete",
                            "Targeted checks were skipped because the host had more than 200 open TCP ports.",
                        )
                continue

            if len(open_ports) > MAX_DEEP_PROBE_PORTS:
                emit(f"[2/4] {ip}: {len(open_ports)} open ports exceeds "
                     f"MAX_DEEP_PROBE_PORTS={MAX_DEEP_PROBE_PORTS}; "
                     f"deep-probing the highest-priority {MAX_DEEP_PROBE_PORTS} only.")
                ranked_ports = list(dict.fromkeys(
                    svc.port for svc in sorted(open_services, key=_deep_probe_priority)
                ))
                selected_ports = set(ranked_ports[:MAX_DEEP_PROBE_PORTS])
                omitted_count = len(set(ranked_ports) - selected_ports)
                if vuln_checks and omitted_count:
                    emit(
                        f"[2/4] {ip}: targeted vulnerability checks are limited to "
                        f"the {len(selected_ports)} deep-probed ports; {omitted_count} open port(s) were omitted."
                    )
                open_ports = sorted(
                    (str(port) for port in selected_ports), key=int,
                )

            scanned_ports = {int(port) for port in open_ports}
            if vuln_checks:
                for service in open_services:
                    if service.port not in scanned_ports:
                        _record_vuln_check_coverage(
                            service, ip, "incomplete",
                            "Targeted check omitted by the bounded deep-probe port limit.",
                        )

            # Mark previously-open ports as "unknown" so a dead port that
            # Nmap omits from this pass (because of --open) gets reconciled.
            # NOTE: iterate PortService objects, not int keys — target.ports
            # is keyed by "port/protocol" strings, not by int.
            prev_open_services = [
                s for s in target.ports.values()
                if s.state == "open" and s.port in scanned_ports
            ]
            for svc in prev_open_services:
                svc.state = "unknown"

            port_csv = ",".join(open_ports)
            emit(f"[2/4] Deep-probing {ip} on open ports ({port_csv})...")
            service_scan_args = (["-A"] if aggressive_scan else ["-sV", "-sC"])
            service_scan_args.extend(["-p", port_csv])
            service_scan_args.extend(["--host-timeout", str(profile["host_timeout"])])
            if profile_name == "quick":
                service_scan_args.append("--version-light")
            elif profile_name == "thorough":
                service_scan_args.append("--version-all")
            if os_detection and not aggressive_scan:
                service_scan_args.extend(["-O", "--osscan-guess", "--osscan-limit"])
            service_scan_args.extend(["--script", ",".join(SAFE_SERVICE_SCRIPTS), "--open"])
            service_scan_args.extend(["--script-timeout", str(profile["script_timeout"])])
            narrow_xml = self._run_xml(
                [ip],
                service_scan_args,
                on_progress=on_progress,
                stage=f"{'Service/OS' if os_detection else 'Service version'} scan for {ip}",
            )
            self._parse_pass(
                narrow_xml, existing_targets=targets,
                on_progress=on_progress, stage=f"Service/OS scan for {ip}",
            )

            # Reconcile: ports that were scanned but didn't come back open
            # are treated as closed/filtered going forward.
            for svc in prev_open_services:
                if svc.state == "unknown":
                    svc.state = "closed"

            for svc in target.ports.values():
                if svc.state == "open":
                    self.clue_engine.ingest_port_service(
                        target, svc, source="nmap_sv",
                    )

            # ── Follow-up pass grouped by script set ─────────────────────
            follow_groups: dict[tuple[str, ...], list[int]] = {}
            for svc in target.ports.values():
                if (
                    svc.state != "open"
                    or svc.follow_up_ran
                    or svc.port not in scanned_ports
                ):
                    continue
                remaining_seconds = (
                    self._deadline - time.perf_counter()
                    if self._deadline is not None
                    else None
                )
                scripts = self.clue_engine.follow_up_scripts_for_port(
                    svc,
                    remaining_seconds,
                )
                if not scripts:
                    svc.follow_up_ran = True
                    continue
                key = tuple(sorted(scripts))
                follow_groups.setdefault(key, []).append(svc.port)

            for scripts_key, port_list in follow_groups.items():
                if self._deadline is not None and time.perf_counter() >= self._deadline:
                    emit(f"[!] Follow-up on {ip}:{','.join(map(str, port_list))} skipped_budget: assessment time budget exhausted.")
                    continue
                script_csv = ",".join(scripts_key)
                port_csv_f = ",".join(str(p) for p in sorted(port_list))
                emit(f"[2/4] Clue follow-up on {ip}:{port_csv_f} -> {script_csv}")
                follow_args = ["-sV", "-p", port_csv_f]
                follow_args.extend(["--host-timeout", str(profile["host_timeout"])])
                if profile_name == "quick":
                    follow_args.append("--version-light")
                elif profile_name == "thorough":
                    follow_args.append("--version-all")
                if 5432 in port_list:
                    # PostgreSQL often hides its exact version from unauthenticated
                    # startup probes. Try every Nmap version probe on that port.
                    follow_args.append("--version-all")
                follow_args.extend([
                    "--script", script_csv,
                    "--script-timeout", str(profile["script_timeout"]),
                    "--open",
                ])
                fup_xml = self._run_xml(
                    [ip],
                    follow_args,
                    on_progress=on_progress,
                    stage=f"Clue follow-up {ip}:{port_csv_f} ({script_csv})",
                )
                self._parse_pass(
                    fup_xml, existing_targets=targets,
                    on_progress=on_progress, stage=f"Clue follow-up {ip}:{port_csv_f}",
                )
                for p in port_list:
                    refreshed = target.get_or_create_port(p, "tcp")
                    refreshed.follow_up_ran = True
                    self.clue_engine.ingest_port_service(
                        target, refreshed, source="followup",
                    )

            if vuln_checks:
                vuln_groups: dict[tuple[str, ...], list[int]] = {}
                for svc in target.ports.values():
                    if (
                        svc.state != "open" or svc.protocol != "tcp"
                        or svc.port not in scanned_ports
                    ):
                        continue
                    remaining_seconds = (
                        self._deadline - time.perf_counter()
                        if self._deadline is not None
                        else None
                    )
                    scripts = self.clue_engine.vulnerability_scripts_for_port(
                        svc,
                        remaining_seconds,
                    )
                    if scripts:
                        vuln_groups.setdefault(tuple(sorted(scripts)), []).append(svc.port)
                    else:
                        _record_vuln_check_coverage(
                            svc, ip, "not_applicable",
                            "No allowlisted vulnerability script matched the identified service.",
                        )
                if not vuln_groups:
                    emit(
                        f"[2/4] {ip}: vulnerability checks requested, but no "
                        "allowlisted scripts matched the identified service products; skipped."
                    )
                for scripts_key, port_list in vuln_groups.items():
                    if self._deadline is not None and time.perf_counter() >= self._deadline:
                        emit(f"[!] Vulnerability checks on {ip}:{','.join(map(str, port_list))} skipped_budget: assessment time budget exhausted.")
                        for port in port_list:
                            _record_vuln_check_coverage(
                                target.get_or_create_port(port, "tcp"),
                                ip,
                                "skipped_budget",
                                "The assessment time budget expired before this check ran.",
                            )
                        continue
                    script_csv = ",".join(scripts_key)
                    port_csv_v = ",".join(str(port) for port in sorted(port_list))
                    stage = f"Targeted vulnerability checks {ip}:{port_csv_v}"
                    emit(f"[2/4] {stage} -> {script_csv}")
                    vuln_args = [
                        "-sV", "-p", port_csv_v,
                        "--host-timeout", str(profile["host_timeout"]),
                    ]
                    vuln_args.extend([
                        "--script", script_csv,
                        "--script-timeout", str(profile["script_timeout"]),
                        "--open",
                    ])
                    vuln_xml = self._run_xml(
                        [ip], vuln_args,
                        on_progress=on_progress,
                        stage=stage,
                    )
                    try:
                        vuln_root = ElementTree.fromstring(vuln_xml)
                        finished = vuln_root.find("./runstats/finished")
                        check_status = (
                            "completed"
                            if vuln_root.tag == "nmaprun"
                            and (finished is None or finished.get("exit") == "success")
                            else "incomplete"
                        )
                        check_reason = (
                            "Allowlisted targeted vulnerability scripts completed."
                            if check_status == "completed"
                            else "Nmap reported an incomplete targeted vulnerability check."
                        )
                    except ElementTree.ParseError:
                        check_status = "incomplete"
                        check_reason = "Nmap returned invalid XML for the targeted vulnerability check."
                    self._parse_pass(
                        vuln_xml, existing_targets=targets,
                        on_progress=on_progress, stage=stage,
                    )
                    for port in port_list:
                        refreshed = target.get_or_create_port(port, "tcp")
                        self.clue_engine.ingest_port_service(
                            target, refreshed, source="nmap_vuln_check",
                        )
                        _record_vuln_check_coverage(
                            refreshed, ip, check_status, check_reason,
                        )

        emit(f"[2/4] Deep probing and follow-ups completed in {time.perf_counter() - probing_started:.1f}s.")

        final_open = sum(
            1 for t in targets.values() for s in t.ports.values() if s.state == "open"
        )
        emit(f"[4/4] Done: {len(targets)} host(s), {final_open} open port(s) with clues.")
        return targets
