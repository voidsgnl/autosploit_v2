"""Clue extraction, service family grouping, and follow-up probe selection."""

from __future__ import annotations

import re
from typing import Iterable

from core.models import Clue, HostTarget, PortService, ServiceFamily


CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
DVWA_TITLE_RE = re.compile(r"(?:damn\s+vulnerable\s+web\s+application|\bdvwa\b)", re.IGNORECASE)
DVWA_VERSION_RE = re.compile(r"\bdvwa\b\D{0,8}v?(\d+(?:\.\d+)+)", re.IGNORECASE)
DVWA_SECURITY_RE = re.compile(r"\bsecurity=([^;\s]+)", re.IGNORECASE)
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
    if any(k in text for k in ("smtp", "smtps", "imap", "imaps", "pop3", "pop3s")) or (
        proto == "tcp" and port in (25, 110, 143, 465, 587, 993, 995, 2525)
    ):
        return ServiceFamily.MAIL
    if "ldap" in text or (proto == "tcp" and port in (389, 636, 3268, 3269)):
        return ServiceFamily.LDAP
    if "dns" in text or service_name.lower() in ("domain", "mdns") or port in (53, 5353):
        return ServiceFamily.DNS
    if "ntp" in text or (proto == "udp" and port == 123):
        return ServiceFamily.NTP
    if any(k in text for k in ("rdp", "ms-wbt-server", "vnc", "telnet")) or (
        proto == "tcp" and port == 3389
    ):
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

        if svc.family == ServiceFamily.WEB:
            title = str((svc.nse_scripts or {}).get("http-title") or "")
            headers = str((svc.nse_scripts or {}).get("http-headers") or "")
            if DVWA_TITLE_RE.search(title):
                version_match = DVWA_VERSION_RE.search(title)
                metadata = {"application": "DVWA"}
                if version_match:
                    metadata["version"] = version_match.group(1)
                svc.add_clue(Clue(
                    source="nmap_nse",
                    kind="web_application",
                    value="DVWA",
                    confidence=0.99,
                    metadata=metadata,
                ))
                security_match = DVWA_SECURITY_RE.search(headers)
                if security_match:
                    svc.add_clue(Clue(
                        source="nmap_nse",
                        kind="web_app_setting",
                        value=f"security={security_match.group(1)}",
                        confidence=0.99,
                        metadata={"application": "DVWA"},
                    ))
            cookie_probe = str((svc.nse_scripts or {}).get("http-cookie-flags") or "").lower()
            for fragment, setting in (
                ("httponly flag not set", "session cookie missing HttpOnly"),
                ("secure flag not set and https in use", "session cookie missing Secure over HTTPS"),
            ):
                if fragment in cookie_probe:
                    svc.add_clue(Clue(
                        source="nmap_nse",
                        kind="web_app_setting",
                        value=setting,
                        confidence=0.95,
                        metadata={"application": "DVWA", "script": "http-cookie-flags"},
                    ))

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
            # HTTP method information helps characterize reachable web surfaces.
            scripts.extend(["http-methods", "http-enum"])
            if DVWA_TITLE_RE.search(combined):
                scripts.extend(["http-cookie-flags", "http-security-headers"])
            if "wordpress" in combined:
                scripts.append("http-enum")
            if svc.port == 443 or "https" in combined or "ssl" in combined:
                scripts.append("ssl-enum-ciphers")
            if "wordpress" in combined:
                scripts.append("http-wordpress-enum")
        elif svc.family == ServiceFamily.SMB:
            scripts.extend([
                "smb-os-discovery", "smb-protocols", "smb-security-mode",
                "smb-enum-shares", "smb-enum-users",
            ])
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
        elif svc.family == ServiceFamily.MAIL:
            if any(token in combined for token in ("smtp", "smtps")) or svc.port in (25, 465, 587, 2525):
                scripts.append("smtp-commands")
            elif "imap" in combined or svc.port in (143, 993):
                scripts.append("imap-capabilities")
            elif "pop3" in combined or svc.port in (110, 995):
                scripts.append("pop3-capabilities")
        elif svc.family == ServiceFamily.DNS:
            scripts.append("dns-nsid")
        elif svc.family == ServiceFamily.LDAP:
            scripts.append("ldap-rootdse")
        elif svc.family == ServiceFamily.NTP:
            scripts.append("ntp-info")
        elif svc.family == ServiceFamily.REMOTE_ACCESS and (
            "rdp" in combined or svc.port == 3389
        ):
            scripts.extend(["rdp-enum-encryption", "rdp-ntlm-info"])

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
