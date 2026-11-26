"""Clue extraction, service family grouping, and follow-up probe selection."""

from __future__ import annotations

import re
from typing import Iterable

from core.models import Clue, HostTarget, PortService, ServiceFamily


CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CPE_RE = re.compile(
    r"\bcpe:(?:2\.3:[aho]|/[aho]):[^\s\"'<>]+",
    re.IGNORECASE,
)

WEB_PORTS: frozenset[int] = frozenset({
    80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9443, 10443,
})


def classify_service_family(port: int, protocol: str, service_name: str, product: str) -> ServiceFamily:
    """Group open ports by service family for scoped follow-up probing."""
    text = f"{service_name} {product}".lower()
    proto = (protocol or "tcp").lower()

    if any(k in text for k in (
        "http", "https", "apache", "nginx", "iis", "tomcat", "jetty",
        "lighttpd", "caddy",
    )):
        return ServiceFamily.WEB
    if "ssh" in text or (proto == "tcp" and port == 22):
        return ServiceFamily.SSH
    if any(k in text for k in ("smb", "netbios", "microsoft-ds", "samba")) or (
        proto == "tcp" and port in (139, 445)
    ):
        return ServiceFamily.SMB
    if any(k in text for k in (
        "mysql", "mariadb", "postgresql", "postgres", "redis", "mongodb",
        "mssql", "oracle",
    )):
        return ServiceFamily.DATABASE
    if "ftp" in text or (proto == "tcp" and port in (21, 990)):
        return ServiceFamily.FTP
    if any(k in text for k in ("smtp", "smtps", "imap", "imaps", "pop3", "pop3s")):
        return ServiceFamily.MAIL
    if any(k in text for k in ("rdp", "ms-wbt-server", "vnc", "telnet")):
        return ServiceFamily.REMOTE_ACCESS
    if proto == "tcp" and port in WEB_PORTS:
        return ServiceFamily.WEB
    return ServiceFamily.OTHER


def extract_cves_from_text(text: str) -> list[str]:
    """Extract normalized unique CVE IDs from script output or banners."""
    if not text:
        return []
    found = [m.group(0).upper() for m in CVE_RE.finditer(text)]
    return list(dict.fromkeys(found))


def extract_cpes_from_text(text: str) -> list[str]:
    """Extract normalized unique CPE 2.2/2.3 strings, stripping trailing punctuation."""
    if not text:
        return []
    found = [
        m.group(0).strip().rstrip(".,;:)")
        for m in CPE_RE.finditer(text)
    ]
    return list(dict.fromkeys(found))


class ClueEngine:
    """Turns raw scan/service attributes into normalized clues and follow-up scripts."""

    def ingest_port_service(
        self,
        target: HostTarget,
        svc: PortService,
        source: str = "nmap_sv",
    ) -> PortService:
        """Normalize service family, extract clues, and record NSE CVEs."""
        svc.family = classify_service_family(
            svc.port, svc.protocol, svc.service_name, svc.product
        )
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

        # CPE de-dupe against stripped forms (CE4)
        existing_cpes = {c.strip() for c in svc.cpe if c and c.strip()}
        for cpe in list(svc.cpe):
            clean_cpe = (cpe or "").strip()
            if clean_cpe and clean_cpe not in existing_cpes:
                svc.cpe.append(clean_cpe)
                existing_cpes.add(clean_cpe)
            if clean_cpe:
                svc.add_clue(
                    Clue(source=source, kind="cpe", value=clean_cpe, confidence=0.9)
                )

        for script_id, output in (svc.nse_scripts or {}).items():
            text_out = str(output or "")

            for cpe in extract_cpes_from_text(text_out):
                if cpe not in existing_cpes:
                    svc.cpe.append(cpe)
                    existing_cpes.add(cpe)
                svc.add_clue(
                    Clue(
                        source="nmap_nse",
                        kind="cpe",
                        value=cpe,
                        confidence=0.85,
                        metadata={"script": script_id},
                    )
                )

            for cve in extract_cves_from_text(text_out):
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
                first_line = text_out.strip().splitlines()[0]
                title_val = re.sub(r"\s+", " ", first_line).strip()[:160]
                if title_val:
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
                    confidence=(
                        min(0.95, max(0.5, target.os_accuracy / 100.0))
                        if target.os_accuracy
                        else 0.7
                    ),
                )
            )

        return svc

    def follow_up_scripts_for_port(self, svc: PortService) -> list[str]:
        """Select scoped follow-up NSE scripts only when a port already yielded a clue."""
        if svc.follow_up_ran or svc.state != "open":
            return []

        scripts: list[str] = []
        combined = (
            f"{svc.service_name} {svc.product} {svc.extrainfo} "
            f"{' '.join(svc.nse_scripts.values())}"
        ).lower()

        if svc.family == ServiceFamily.WEB:
            scripts.append("http-methods")
            # http-enum is a brute-force enumerator; run it only when we have
            # positive evidence of an app behind the port (CE5).
            has_title = any(cl.kind == "http_title" for cl in svc.clues)
            non_default_product = (
                svc.product
                and svc.product.lower() not in (
                    "http", "httpd", "nginx", "apache httpd",
                    "microsoft httpapi", "lighttpd",
                )
            )
            if has_title or non_default_product or "wordpress" in combined:
                scripts.append("http-enum")
            if svc.port == 443 or "https" in combined or "ssl" in combined:
                scripts.append("ssl-enum-ciphers")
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
            scripts.append("ftp-syst")

        return list(dict.fromkeys(scripts))

    def collect_all_cves(self, targets: Iterable[HostTarget]) -> list[str]:
        """Return deduplicated (case-insensitive) CVEs across all hosts, ports, and clues."""
        seen: dict[str, str] = {}

        def _add(raw: str) -> None:
            if not raw:
                return
            key = str(raw).upper()
            seen.setdefault(key, key)

        for target in targets:
            for cve in target.shodan_cves:
                _add(cve)
            for clue in target.clues:
                if clue.kind == "cve":
                    _add(clue.value)
            for svc in target.ports.values():
                for cve in svc.nse_cves:
                    _add(cve)
                for clue in svc.clues:
                    if clue.kind == "cve":
                        _add(clue.value)
        return list(seen.values())