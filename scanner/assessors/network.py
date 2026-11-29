"""Follow-up selection for databases and other network services."""

from core.models import PortService

from .base import BaseAssessor, service_context


class DatabaseAssessor(BaseAssessor):
    def follow_up_scripts(self, service: PortService) -> list[str]:
        context = service_context(service)
        if "mysql" in context or service.port == 3306:
            return ["mysql-info"]
        if "postgres" in context or service.port == 5432:
            return ["pgsql-info"]
        if "redis" in context or service.port == 6379:
            return ["redis-info"]
        if "mongodb" in context or service.port in (27017, 27018):
            return ["mongodb-info", "mongodb-databases"]
        if "mssql" in context or service.port in (1433, 1434):
            return ["ms-sql-info", "ms-sql-config"]
        if "oracle" in context or service.port in (1521, 1522):
            return ["oracle-tns-version"]
        return []


class MailAssessor(BaseAssessor):
    def follow_up_scripts(self, service: PortService) -> list[str]:
        context = service_context(service)
        if any(token in context for token in ("smtp", "smtps")) or service.port in (25, 465, 587, 2525):
            return ["smtp-commands"]
        if "imap" in context or service.port in (143, 993):
            return ["imap-capabilities"]
        if "pop3" in context or service.port in (110, 995):
            return ["pop3-capabilities"]
        return []

    def vulnerability_scripts(self, service: PortService) -> list[str]:
        context = service_context(service)
        scripts = []
        if "exim" in context:
            scripts.extend(("smtp-vuln-cve2010-4344", "smtp-vuln-cve2011-1764"))
        if "postfix" in context:
            scripts.append("smtp-vuln-cve2011-1720")
        return scripts


class NetworkAssessor(BaseAssessor):
    def follow_up_scripts(self, service: PortService) -> list[str]:
        context = service_context(service)
        if service.family.value == "ftp":
            return ["ftp-anon", "ftp-syst"]
        if service.family.value == "dns":
            return ["dns-nsid"]
        if service.family.value == "ldap":
            return ["ldap-rootdse"]
        if service.family.value == "ntp":
            return ["ntp-info"]
        if service.family.value == "remote_access" and ("rdp" in context or service.port == 3389):
            return ["rdp-enum-encryption", "rdp-ntlm-info"]
        return []
