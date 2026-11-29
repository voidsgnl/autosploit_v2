"""Service-family assessors used by the shared Nmap pipeline."""

from core.models import ServiceFamily

from .base import ServiceAssessor
from .network import DatabaseAssessor, MailAssessor, NetworkAssessor
from .smb import SmbAssessor
from .ssh import SshAssessor
from .web import WebAssessor


def build_assessor_registry() -> dict[ServiceFamily, ServiceAssessor]:
    """Return the built-in service assessors; shared Nmap remains the executor."""
    registry: dict[ServiceFamily, ServiceAssessor] = {
        ServiceFamily.WEB: WebAssessor(),
        ServiceFamily.SSH: SshAssessor(),
        ServiceFamily.SMB: SmbAssessor(),
        ServiceFamily.DATABASE: DatabaseAssessor(),
        ServiceFamily.MAIL: MailAssessor(),
    }
    generic = NetworkAssessor()
    for family in (
        ServiceFamily.FTP, ServiceFamily.DNS, ServiceFamily.LDAP,
        ServiceFamily.NTP, ServiceFamily.REMOTE_ACCESS,
    ):
        registry[family] = generic
    return registry


