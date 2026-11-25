"""Shodan host enrichment client for AutoSploit v2."""

from __future__ import annotations

import os
from typing import Any

import requests

from core.models import Clue, HostTarget, ServiceFamily


SHODAN_HOST_URL = "https://api.shodan.io/shodan/host/{ip}"


def _infer_family(port: int, transport: str, service_name: str, product: str) -> ServiceFamily:
    text = f"{service_name} {product}".lower()
    if any(k in text for k in ("http", "https", "nginx", "apache", "iis", "tomcat", "jetty", "lighttpd")):
        return ServiceFamily.WEB
    if "ssh" in text or port == 22:
        return ServiceFamily.SSH
    if any(k in text for k in ("smb", "netbios", "cifs", "microsoft-ds")) or port in (139, 445):
        return ServiceFamily.SMB
    if any(k in text for k in ("mysql", "mariadb", "postgres", "redis", "mongo", "mssql", "oracle")):
        return ServiceFamily.DATABASE
    if "ftp" in text or port == 21:
        return ServiceFamily.FTP
    if any(k in text for k in ("smtp", "imap", "pop3")) or port in (25, 110, 143, 465, 587, 993, 995):
        return ServiceFamily.MAIL
    if any(k in text for k in ("rdp", "vnc", "telnet")) or port in (23, 3389, 5900):
        return ServiceFamily.REMOTE_ACCESS
    if transport.lower() == "tcp" and port == 80:
        return ServiceFamily.WEB
    return ServiceFamily.OTHER


class ShodanClient:
    """Fetches host intelligence from Shodan and attaches structured clues to HostTarget."""

    def __init__(
        self,
        api_key: str = "",
        timeout: int = 15,
        session: requests.Session | None = None,
    ) -> None:
        self.api_key = (api_key or os.environ.get("SHODAN_API_KEY", "")).strip()
        self.timeout = timeout
        self.session = session or requests.Session()

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    def fetch_host(self, ip: str) -> dict[str, Any] | None:
        """Query Shodan host endpoint for a single IPv4/IPv6 address."""
        if not self.enabled or not ip:
            return None
        try:
            resp = self.session.get(
                SHODAN_HOST_URL.format(ip=ip.strip()),
                params={"key": self.api_key},
                timeout=self.timeout,
            )
            if resp.status_code != 200:
                return None
            data = resp.json()
            return data if isinstance(data, dict) else None
        except (requests.RequestException, ValueError):
            return None

    def enrich_target(self, target: HostTarget) -> HostTarget:
        """Enrich an existing HostTarget with Shodan banners, OS, tags, and CVEs."""
        payload = self.fetch_host(target.ip)
        if not payload:
            return target

        hostnames = payload.get("hostnames") or []
        if hostnames and not target.hostname:
            target.hostname = str(hostnames[0]).strip()
            target.clues.append(
                Clue(source="shodan", kind="hostname", value=target.hostname, confidence=0.65)
            )

        os_val = payload.get("os")
        if os_val and not target.os_name:
            target.os_name = str(os_val).strip()
            target.clues.append(
                Clue(source="shodan", kind="os", value=target.os_name, confidence=0.65)
            )

        tags = [str(t).strip() for t in (payload.get("tags") or []) if str(t).strip()]
        if tags:
            target.shodan_tags = sorted(set(target.shodan_tags + tags))

        host_cves = [
            str(c).upper().strip()
            for c in (payload.get("vulns") or [])
            if str(c).strip()
        ]
        if host_cves:
            target.shodan_cves = sorted(set(target.shodan_cves + host_cves))
            for cve in host_cves:
                target.clues.append(
                    Clue(source="shodan", kind="cve", value=cve, confidence=0.75)
                )

        for banner in payload.get("data") or []:
            if not isinstance(banner, dict):
                continue
            port = banner.get("port")
            if not isinstance(port, int):
                continue
            transport = str(banner.get("transport") or "tcp").lower()
            product = str(banner.get("product") or "").strip()
            version = str(banner.get("version") or "").strip()
            service_name = str(banner.get("_shodan", {}).get("module") or banner.get("product") or "").strip()
            cpes = [str(c).strip() for c in (banner.get("cpe") or banner.get("cpes") or []) if str(c).strip()]

            svc = target.get_or_create_port(port, transport)
            if not svc.service_name and service_name:
                svc.service_name = service_name
            if not svc.product and product:
                svc.product = product
            if not svc.version and version:
                svc.version = version
            if svc.family == ServiceFamily.OTHER:
                svc.family = _infer_family(port, transport, svc.service_name, svc.product)

            for cpe in cpes:
                if cpe not in svc.cpe:
                    svc.cpe.append(cpe)
                svc.add_clue(Clue(source="shodan", kind="cpe", value=cpe, confidence=0.7))

            if product:
                svc.add_clue(
                    Clue(
                        source="shodan",
                        kind="product",
                        value=product,
                        confidence=0.65,
                        metadata={"version": version},
                    )
                )
            if version:
                svc.add_clue(
                    Clue(
                        source="shodan",
                        kind="version",
                        value=version,
                        confidence=0.65,
                        metadata={"product": product},
                    )
                )

            banner_vulns = banner.get("vulns") or {}
            if isinstance(banner_vulns, dict):
                for cve in banner_vulns.keys():
                    cve_id = str(cve).upper().strip()
                    if cve_id:
                        if cve_id not in svc.nse_cves:
                            svc.nse_cves.append(cve_id)
                        svc.add_clue(
                            Clue(
                                source="shodan",
                                kind="cve",
                                value=cve_id,
                                confidence=0.8,
                                metadata={"port": port},
                            )
                        )

        return target