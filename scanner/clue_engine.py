"""Clue extraction, service family grouping, and follow-up probe selection."""

from __future__ import annotations

import re
from typing import Iterable

from core.models import Clue, HostTarget, PortService, ServiceFamily


CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CPE_RE = re.compile(r"\bcpe:2\.3:[aho]:[^\s\"'<>]+", re.IGNORECASE)


def classify_service_family(port: int, protocol: str, service_name: str, product: str) -> ServiceFamily:
    """Group open ports by service family for scoped follow-up probing."""
    text = f"{service_name} {product}".lower()
    proto = (protocol or "tcp").lower()

    if any(k in text for k in ("http", "https", "apache", "nginx", "iis", "tomcat", "jetty", "lighttpd", "caddy")):
        return ServiceFamily.WEB
    if "ssh" in text or (proto == "tcp" and port == 22):
        return ServiceFamily.SSH
    if any(k in text for k in ("smb", "netbios", "microsoft-ds", "samba")) or (proto == "tcp" and port in (139, 445)):
        return ServiceFamily.SMB
    if any(k in text for k in ("mysql", "mariadb", "postgresql", "postgres", "redis", "mongodb", "mssql", "oracle")):
        return ServiceFamily.DATABASE
    if "ftp" in text or (proto == "tcp" and port in (21, 990)):
        return ServiceFamily.FTP
    if any(k in text for k in ("smtp", "smtps", "imap", "imaps", "pop3", "pop3s")):
        return ServiceFamily.MAIL
    if any(k in text for k in ("rdp", "ms-wbt-server", "vnc", "telnet")):
        return ServiceFamily.REMOTE_ACCESS
    if proto == "tcp" and port in (80, 443, 8000, 8080, 8443):
        return ServiceFamily.WEB
    return ServiceFamily.OTHER


def extract_cves_from_text(text: str) -> list[str]:
    """Extract normalized unique CVE IDs from script output or banners."""
    if not text:
        return []
    found = [m.group(0).upper() for m in CVE_RE.finditer(text)]
    return list(dict.fromkeys(found))


def extract_cpes_from_text(text: str) -> list[str]:
    """Extract normalized unique CPE 2.3 strings from text or XML attributes."""
    if not text:
        return []
    found = [m.group(0).strip() for m in CPE_RE.finditer(text)]
    return list(dict.fromkeys(found))


class ClueEngine:
    """Turns raw scan/service attributes into normalized clues and follow-up scripts."""

    def ingest_port_service(self, target: HostTarget, svc: PortService, source: str = "nmap_sv") -> PortService:
        """Normalize service family, extract clues, and record NSE CVEs."""
        svc.family = classify_service_family(svc.port, svc.protocol, svc.service_name, svc.product)
        svc.add_clue(
            Clue(
                source=source,
                kind="port_group",
                value=svc.family.value,
                confidence=0.9,
                metadata={"port": svc.port, "protocol": svc.protocol},
            )
        )

        if svc.product:
            svc.add_clue(
                Clue(
                    source=source,
                    kind="product",
                    value=svc.product.strip(),
                    confidence=0.85,
                    metadata={"version": svc.version.strip()},
                )
            )
        if svc.version:
            svc.add_clue(
                Clue(
                    source=source,
                    kind="version",
                    value=svc.version.strip(),
                    confidence=0.85,
                    metadata={"product": svc.product.strip()},
                )
            )

        for cpe in list(svc.cpe):
            clean_cpe = cpe.strip()
            if clean_cpe and clean_cpe not in svc.cpe:
                svc.cpe.append(clean_cpe)
            if clean_cpe:
                svc.add_clue(Clue(source=source, kind="cpe", value=clean_cpe, confidence=0.9))

        for script_id, output in (svc.nse_scripts or {}).items():
            text_out = str(output or "")
            for cpe in extract_cpes_from_text(text_out):
                if cpe not in svc.cpe:
                    svc.cpe.append(cpe)
                svc.add_clue(Clue(source="nmap_nse", kind="cpe", value=cpe, confidence=0.85, metadata={"script": script_id}))

            cves = extract_cves_from_text(text_out)
            for cve in cves:
                if cve not in svc.nse_cves:
                    svc.nse_cves.append(cve)
                svc.add_clue(
                    Clue(
                        source="nmap_nse",
                        kind="cve",
                        value=cve,
                        confidence=0.85,
                        metadata={"script": script_id},
                    )
                )

            if script_id == "http-title" and text_out.strip():
                title_val = text_out.strip().splitlines()[0][:160]
                svc.add_clue(
                    Clue(
                        source="nmap_nse",
                        kind="http_title",
                        value=title_val,
                        confidence=0.75,
                        metadata={"script": script_id},
                    )
                )

        if target.os_name:
            target.clues.append(
                Clue(
                    source=source,
                    kind="os",
                    value=target.os_name,
                    confidence=min(0.95, max(0.5, target.os_accuracy / 100.0)) if target.os_accuracy else 0.7,
                )
            )

        return svc

    def follow_up_scripts_for_port(self, svc: PortService) -> list[str]:
        """Select scoped follow-up NSE scripts only when a port already yielded a clue."""
        if svc.follow_up_ran or svc.state != "open":
            return []

        scripts: list[str] = []
        combined = f"{svc.service_name} {svc.product} {svc.extrainfo} {' '.join(svc.nse_scripts.values())}".lower()

        if svc.family == ServiceFamily.WEB:
            scripts.extend(["http-methods", "http-enum"])
            if "wordpress" in combined:
                scripts.append("http-wordpress-enum")
        elif svc.family == ServiceFamily.SMB:
            scripts.extend(["smb-os-discovery", "smb-protocols"])
        elif svc.family == ServiceFamily.DATABASE:
            if "mysql" in combined or svc.port == 3306:
                scripts.append("mysql-info")
            elif "postgres" in combined or svc.port == 5432:
                scripts.append("pgsql-info")
            elif "redis" in combined or svc.port == 6379:
                scripts.append("redis-info")
        elif svc.family == ServiceFamily.SSH:
            scripts.append("ssh2-enum-algos")
        elif svc.family == ServiceFamily.FTP:
            scripts.append("ftp-anon")

        return list(dict.fromkeys(scripts))

    def collect_all_cves(self, targets: Iterable[HostTarget]) -> list[str]:
        """Return deduplicated CVEs across all hosts, ports, and clues."""
        found: list[str] = []
        for target in targets:
            for cve in target.shodan_cves:
                if cve not in found:
                    found.append(cve)
            for clue in target.clues:
                if clue.kind == "cve" and clue.value not in found:
                    found.append(clue.value)
            for svc in target.ports.values():
                for cve in svc.nse_cves:
                    if cve not in found:
                        found.append(cve)
                for clue in svc.clues:
                    if clue.kind == "cve" and clue.value not in found:
                        found.append(clue.value)
        return found