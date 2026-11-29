"""SSH follow-up selection."""

from core.models import PortService

from .base import BaseAssessor


class SshAssessor(BaseAssessor):
    def follow_up_scripts(self, service: PortService) -> list[str]:
        return ["ssh2-enum-algos", "ssh-hostkey"]

    def vulnerability_scripts(self, service: PortService) -> list[str]:
        context = f"{service.service_name} {service.product} {service.version}".lower()
        if "libssh" in context:
            return ["ssh-auth-methods"]
        return ["ssh-auth-methods"]
