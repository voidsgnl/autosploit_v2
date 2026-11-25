"""Iterative multi-pass Nmap runner: discovery -> grouped service narrowing -> follow-up."""

from __future__ import annotations

import shutil
import subprocess
from typing import Callable, Iterable
from xml.etree import ElementTree

from core.models import HostTarget, PortService
from scanner.clue_engine import ClueEngine


SAFE_SERVICE_SCRIPTS = (
    "banner",
    "http-title",
    "http-headers",
    "ssl-cert",
    "ssh-hostkey",
    "ftp-syst",
)

ProgressCallback = Callable[[str], None]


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


def parse_nmap_xml(xml_text: str, existing_targets: dict[str, HostTarget] | None = None) -> dict[str, HostTarget]:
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
        if status_el is not None and status_el.get("state") == "down":
            continue

        ip = ""
        for addr_el in host_el.findall("address"):
            addr_type = (addr_el.get("addrtype") or "").lower()
            if addr_type in ("ipv4", "ipv6"):
                ip = (addr_el.get("addr") or "").strip()
                break
        if not ip:
            continue

        target = targets.setdefault(ip, HostTarget(ip=ip))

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
                        arch_acc = int(osclass.get("accuracy") or osmatch.get("accuracy") or "0")
                    except ValueError:
                        arch_acc = 0
                    if arch and arch_acc > best_arch_acc:
                        best_arch_acc = arch_acc
                        best_arch = arch

            if best_name and best_acc >= target.os_accuracy:
                target.os_name = best_name
                target.os_accuracy = best_acc
            # Architecture is only useful as a hard compatibility signal when
            # Nmap's OS-class confidence is high. Keep weaker evidence for display
            # and future analysis, but do not let it exclude modules.
            if best_arch and best_arch_acc >= target.architecture_accuracy:
                target.architecture = best_arch
                target.architecture_accuracy = best_arch_acc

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
            state = (state_el.get("state") or "unknown").lower() if state_el is not None else "unknown"
            if state != "open":
                continue

            svc = target.get_or_create_port(port_num, proto)
            svc.state = state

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


class IterativeNmapScanner:
    """Executes discovery, grouped service narrowing, and clue-driven follow-ups."""

    def __init__(
        self,
        nmap_path: str = "",
        clue_engine: ClueEngine | None = None,
        timeout: int = 300,
        runner: Callable[[list[str], int], subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self.nmap_path = find_nmap_binary(nmap_path) if not runner else (nmap_path or "nmap")
        self.clue_engine = clue_engine or ClueEngine()
        self.timeout = timeout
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
        cmd = [self.nmap_path, *extra_args, "-oX", "-", *target_ips]
        try:
            proc = self._runner(cmd, self.timeout)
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
                on_progress(f"[!] {stage} returned invalid or incomplete XML ({exc}); skipping its results.")
            return existing_targets if existing_targets is not None else {}

    def run_pipeline(
        self,
        target_ips: Iterable[str],
        on_progress: ProgressCallback | None = None,
        ports: str | None = None,
    ) -> dict[str, HostTarget]:
        """Run Stage 1 discovery/grouping and Stage 2 scoped narrowing + follow-ups."""
        ips = [ip.strip() for ip in target_ips if ip and ip.strip()]
        if not ips:
            return {}

        def emit(msg: str) -> None:
            if on_progress:
                on_progress(msg)

        # Stage 1: Fast discovery & grouping
        emit(f"[1/4] Discovering live hosts & open ports across {len(ips)} target(s)...")
        discovery_args = ["-T4", "--open"]
        if ports:
            discovery_args.extend(["-p", ports])
        else:
            # Make the existing top-1000 default explicit. Nmap's -F is top 100.
            discovery_args.extend(["--top-ports", "1000"])

        disc_xml = self._run_xml(
            ips,
            discovery_args,
            on_progress=on_progress,
            stage="Host discovery",
        )
        targets = self._parse_pass(disc_xml, on_progress=on_progress, stage="Host discovery")

        for target in targets.values():
            for svc in target.ports.values():
                self.clue_engine.ingest_port_service(target, svc, source="nmap_discovery")

        open_count = sum(
            1
            for t in targets.values()
            for s in t.ports.values()
            if s.state == "open"
        )
        emit(f"[1/4] Found {len(targets)} responsive host(s) with {open_count} open port(s).")

        # Stage 2: Scoped targeted narrowing on open ports only
        for ip, target in targets.items():
            open_ports = sorted(
                {str(s.port) for s in target.ports.values() if s.state == "open"},
                key=int,
            )
            if not open_ports:
                continue

            port_csv = ",".join(open_ports)
            emit(f"[2/4] Deep-probing {ip} on open ports ({port_csv})...")
            narrow_xml = self._run_xml(
                [ip],
                [
                    "-sV",
                    "-O",
                    "--osscan-guess",
                    "-p",
                    port_csv,
                    "--script",
                    ",".join(SAFE_SERVICE_SCRIPTS),
                    "--open",
                ],
                on_progress=on_progress,
                stage=f"Service/OS scan for {ip}",
            )
            self._parse_pass(narrow_xml, existing_targets=targets, on_progress=on_progress, stage=f"Service/OS scan for {ip}")

            for svc in target.ports.values():
                if svc.state == "open":
                    self.clue_engine.ingest_port_service(target, svc, source="nmap_sv")

            # Follow-up pass scoped to ports that produced clues
            for svc in list(target.ports.values()):
                if svc.state != "open" or svc.follow_up_ran:
                    continue
                follow_scripts = self.clue_engine.follow_up_scripts_for_port(svc)
                if not follow_scripts:
                    continue
                svc.follow_up_ran = True
                emit(f"[2/4] Clue follow-up on {ip}:{svc.port} ({svc.family.value}) -> {', '.join(follow_scripts)}")
                fup_xml = self._run_xml(
                    [ip],
                    [
                        "-sV",
                        "-p",
                        str(svc.port),
                        "--script",
                        ",".join(follow_scripts),
                        "--open",
                    ],
                    on_progress=on_progress,
                    stage=f"Clue follow-up {ip}:{svc.port}",
                )
                self._parse_pass(fup_xml, existing_targets=targets, on_progress=on_progress, stage=f"Clue follow-up {ip}:{svc.port}")
                refreshed_svc = target.get_or_create_port(svc.port, svc.protocol)
                refreshed_svc.follow_up_ran = True
                self.clue_engine.ingest_port_service(target, refreshed_svc, source="followup")

        return targets