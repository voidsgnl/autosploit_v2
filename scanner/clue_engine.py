"""Clue extraction, service family grouping, and follow-up probe selection."""

from __future__ import annotations

import re
from typing import Iterable

from core.models import Clue, HostTarget, PortService, ServiceFamily
from scanner.assessors import build_assessor_registry
from scanner.assessors.base import prioritize_assessment_checks


CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CPE_RE = re.compile(
    r"\bcpe:(?:2\.3:[aho]|/[aho]):[^\s\"'<>]+",
    re.IGNORECASE,
)
WAF_MARKERS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.IGNORECASE), label)
    for pattern, label in (
        (r"\bcloudflare\b|\bcf-ray\b", "Cloudflare"),
        (r"\bakamai\b|\bakamaighost\b", "Akamai"),
        (r"\bimperva\b|\bincapsula\b", "Imperva/Incapsula"),
        (r"\bsucuri\b", "Sucuri"),
        (r"\bmod_security\b|\bmodsecurity\b", "ModSecurity"),
        (r"\baws.?waf\b|\bx-amzn-waf\b", "AWS WAF"),
        (r"\bf5\s+asm\b|\bbig-ip\b", "F5 BIG-IP ASM"),
    )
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


def _os_cpe_parts(cpe: str) -> tuple[str, str, str, str]:
    if cpe.startswith("cpe:2.3:"):
        parts = cpe.split(":")[2:]
    elif cpe.startswith("cpe:/"):
        parts = cpe[5:].split(":")
    else:
        return "", "", "", ""
    if len(parts) < 4:
        return "", "", "", ""
    return parts[0], parts[1], parts[2], parts[3]


def infer_target_os(target: HostTarget) -> None:
    """Set a host OS only from explicit OS CPEs or unambiguous service fingerprints."""
    os_cpes = set(target.os_cpes)
    service_text = []
    for service in target.ports.values():
        service_text.append(
            f"{service.product} {service.version} {service.extrainfo}"
        )
        for cpe in service.cpe:
            if _os_cpe_parts(cpe)[0] == "o":
                os_cpes.add(cpe)
    target.os_cpes = sorted(os_cpes)

    authoritative_os_text = (
        target.os_name if target.os_accuracy >= 90 else ""
    )
    text = " ".join([authoritative_os_text, *service_text]).lower()
    cpe_ids = [_os_cpe_parts(cpe) for cpe in target.os_cpes]
    cpe_ids = [identity for identity in cpe_ids if identity[0] == "o"]
    cpe_platforms = {
        "bsd" if vendor in {"freebsd", "openbsd", "netbsd", "dragonfly"}
        else "linux" if vendor in {"canonical", "debian", "linux", "redhat", "ubuntu"}
        else "windows" if vendor == "microsoft"
        else "osx" if vendor == "apple"
        else ""
        for _part, vendor, _product, _version in cpe_ids
    } - {""}

    distributions = {
        "ubuntu": ("Ubuntu Linux", "canonical", "ubuntu_linux"),
        "debian": ("Debian GNU/Linux", "debian", "debian_linux"),
        "centos": ("CentOS Linux", "centos", "centos"),
        "fedora": ("Fedora Linux", "fedoraproject", "fedora"),
        "rhel": ("Red Hat Enterprise Linux", "redhat", "enterprise_linux"),
        "alpine": ("Alpine Linux", "alpine", "alpine_linux"),
        "kali": ("Kali Linux", "kali", "kali_linux"),
        "arch": ("Arch Linux", "arch", "arch_linux"),
    }
    distro_keys = {
        "ubuntu" if vendor == "canonical" and product == "ubuntu_linux"
        else "debian" if vendor == "debian" and product == "debian_linux"
        else "centos" if vendor == "centos"
        else "fedora" if vendor == "fedoraproject"
        else "rhel" if vendor == "redhat"
        else "alpine" if vendor == "alpine"
        else "kali" if vendor == "kali"
        else "arch" if vendor == "arch"
        else ""
        for _part, vendor, product, _version in cpe_ids
    } - {""}
    for key in distributions:
        if re.search(rf"\b{key}\b", text):
            distro_keys.add(key)

    platforms = set(cpe_platforms)
    if distro_keys:
        platforms.add("linux")
    if re.search(r"\b(?:windows|iis|ms-wbt-server)\b", text):
        platforms.add("windows")
    if re.search(r"\b(?:freebsd|openbsd|netbsd|dragonfly)\b", text):
        platforms.add("bsd")
    if re.search(r"\b(?:darwin|macos|mac os)\b", text):
        platforms.add("osx")

    if len(platforms) != 1:
        return
    platform = next(iter(platforms))
    if len(distro_keys) == 1 and platform == "linux":
        distro = next(iter(distro_keys))
        target.os_name = distributions[distro][0]
        if distro == "ubuntu":
            version_match = re.search(
                r"(?<![a-z])ubuntu(?:\d+)?[.-](\d{2}\.\d{2})\b|\bubuntu\s+(\d{2}\.\d{2})\b",
                text,
            )
            if version_match:
                target.os_version = next(
                    value for value in version_match.groups() if value
                )
                vendor, product = distributions[distro][1:]
                inferred_cpe = (
                    f"cpe:2.3:o:{vendor}:{product}:{target.os_version}:"
                    "*:*:*:*:*:*:*"
                )
                if inferred_cpe not in target.os_cpes:
                    target.os_cpes.append(inferred_cpe)
        target.os_accuracy = max(target.os_accuracy, 85)
    elif platform == "linux":
        target.os_name = "Linux"
        target.os_accuracy = max(target.os_accuracy, 80)
    elif platform == "windows":
        target.os_name = "Windows"
        target.os_accuracy = max(target.os_accuracy, 80)
    elif platform == "bsd":
        target.os_name = "BSD"
        target.os_accuracy = max(target.os_accuracy, 80)
    elif platform == "osx":
        target.os_name = "macOS"
        target.os_accuracy = max(target.os_accuracy, 80)

    target.os_cpes = sorted(set(target.os_cpes))


class ClueEngine:
    """Turns raw scan/service attributes into normalized clues and follow-up scripts."""

    def __init__(self) -> None:
        self.assessors = build_assessor_registry()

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
                            observation_type="inferred",
                        )
                    )

        if svc.family == ServiceFamily.WEB:
            web_evidence = " ".join(
                str((svc.nse_scripts or {}).get(script_id) or "")
                for script_id in ("http-headers", "http-title", "banner")
            )
            for marker, product in WAF_MARKERS:
                if marker.search(web_evidence):
                    svc.add_clue(Clue(
                        source="nmap_nse",
                        kind="visibility_constraint",
                        value=f"Possible {product} filtering detected",
                        confidence=0.8,
                        metadata={
                            "product": product,
                            "coverage_impact": "web checks may reflect the filtering layer rather than the origin application",
                        },
                        observation_type="inferred",
                    ))
            if re.search(r"(?:HTTP/\d(?:\.\d)?\s+429\b|\btoo many requests\b|\brate.?limit(?:ed|ing)?\b)", web_evidence, re.IGNORECASE):
                svc.add_clue(Clue(
                    source="nmap_nse",
                    kind="visibility_constraint",
                    value="Possible HTTP rate limiting detected",
                    confidence=0.75,
                    metadata={"coverage_impact": "repeated web requests may be throttled"},
                    observation_type="inferred",
                ))
        infer_target_os(target)
        if target.os_name:
            clue_source = "service_os_inference" if target.os_accuracy < 90 else source
            os_clue = Clue(
                source=clue_source,
                kind="os",
                value=target.os_name,
                confidence=min(0.95, max(0.5, target.os_accuracy / 100.0)),
                metadata={
                    "version": target.os_version,
                    "cpes": list(target.os_cpes),
                },
                observation_type=(
                    "inferred" if clue_source == "service_os_inference" else "observed"
                ),
            )
            existing = next(
                (
                    clue for clue in target.clues
                    if clue.source == os_clue.source and clue.kind == "os"
                ),
                None,
            )
            if existing is None:
                target.clues.append(os_clue)
            else:
                existing.value = os_clue.value
                existing.confidence = os_clue.confidence
                existing.metadata = os_clue.metadata

        self.assess_service(svc)
        return svc

    def follow_up_scripts_for_port(self, svc: PortService, remaining_seconds: float | None = None) -> list[str]:
        """Select scoped follow-up NSE scripts only when a port already yielded a clue."""
        if svc.follow_up_ran or svc.state != "open":
            return []
        assessor = self.assessors.get(svc.family)
        scripts = assessor.follow_up_scripts(svc) if assessor else []
        return prioritize_assessment_checks(scripts, remaining_seconds)

    def vulnerability_scripts_for_port(self, svc: PortService, remaining_seconds: float | None = None) -> list[str]:
        """Select allowlisted, clue-backed checks through the service assessor."""
        assessor = self.assessors.get(svc.family)
        scripts = assessor.vulnerability_scripts(svc) if assessor else []
        return prioritize_assessment_checks(scripts, remaining_seconds)

    def assess_service(self, svc: PortService) -> dict:
        """Run the assessor contract and retain normalized evidence for reports."""
        assessor = self.assessors.get(svc.family)
        if assessor is None:
            return {}
        result = assessor.assess(svc)
        payload = result.to_dict()
        svc.assessments = [payload]
        for clue in result.evidence:
            svc.add_clue(clue)
        return payload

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
