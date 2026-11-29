"""SMB follow-up selection."""

from core.models import PortService

from .base import BaseAssessor


class SmbAssessor(BaseAssessor):
    def follow_up_scripts(self, service: PortService) -> list[str]:
        return [
            "smb-os-discovery", "smb-protocols", "smb-security-mode",
            "smb-enum-shares", "smb-enum-users",
            "smb2-time",
        ]

    def vulnerability_scripts(self, service: PortService) -> list[str]:
        if service.port not in (139, 445):
            return []
        identity = f"{service.service_name} {service.product} {service.version}".lower()
        scripts = ["smb-vuln-ms17-010"]
        if "samba" in identity:
            scripts.append("smb-vuln-cve-2017-7494")
        return scripts
