"""Strict candidate matching, normalization, and scoring against service clues and NVD data."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable

from core.models import CandidateModule, HostTarget, PortService, ServiceFamily


CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CVE_MODULE_PATH_RE = re.compile(
    r"\bcve[_-](\d{4})[_-](\d{4,7})\b", re.IGNORECASE,
)
VERSION_TOKEN_RE = re.compile(r"v?\d+(?:\.\d+){1,3}", re.IGNORECASE)
SEGMENT_SPLIT_RE = re.compile(r"[^a-z0-9]+")
MODULE_PART_SPLIT_RE = re.compile(r"[/_.-]+")

# Hard caps on attacker-controlled / vendor-controlled text we tokenize.
MAX_CLUE_LEN = 65536
MAX_NSE_LEN = 65536

STOPWORDS: frozenset[str] = frozenset({
    "server",
    "daemon",
    "service",
    "net",
    "http",
    "https",
    "www",
    "web",
    "unknown",
    "tcpwrapped",
    "ssl",
    "tls",
    "tcp",
    "udp",
    "port",
    "host",
    "client",
    "remote",
    "local",
    "module",
    "exploit",
    "auxiliary",
    "scanner",
    "login",
    "version",
    "release",
    "build",
    "linux",
    "unix",
    "windows",
    "win32",
    "win64",
    "osx",
    "macos",
    "darwin",
    "bsd",
    "freebsd",
    "openbsd",
    "netbsd",
    "debian",
    "ubuntu",
    "centos",
    "fedora",
    "rhel",
    "alpine",
    "kali",
    "content",
    "type",
    "request",
    "response",
    "method",
    "header",
    "date",
    "default",
    "page",
    "path",
    "cookie",
    "control",
    "connection",
    "close",
    "cache",
    "expires",
    "pragma",
    "revalidate",
    "must",
    "no",
    # Protocol/HTTP syntax tokens are common in banners and unrelated module names.
    "get",
    "ssh",
})

CLUE_TOKEN_KINDS: frozenset[str] = frozenset({
    "http_title",
    "http_header",
    "path",
    "banner",
    "product",
    "cpe",
})

CLUE_NSE_SCRIPTS: frozenset[str] = frozenset({
    "http-title",
    "http-headers",
    "banner",
    "ssl-cert",
    "ssh-hostkey",
    "ftp-syst",
})

EXAMPLE_PATH_SEGMENTS: frozenset[str] = frozenset({
    "example",
    "examples",
    "sample",
    "samples",
    "demo",
    "test",
    "testing",
    "mock",
    "dummy",
    "template",
})

NON_SSH_NOISE_TOKENS: frozenset[str] = frozenset({
    "firefox",
    "chrome",
    "chromium",
    "safari",
    "edge",
    "opera",
    "browser",
    "lp",
    "lpd",
    "cups",
    "printer",
    "print",
    "wordpress",
    "drupal",
    "joomla",
    "magento",
    "prestashop",
    "phpmyadmin",
    "roundcube",
    "squirrelmail",
    "unrar",
    "rar",
    "zip",
    "tar",
    "pdf",
    "antivirus",
    "escan",
    "clamav",
    "proftp",
    "proftpd",
    "vsftpd",
    "pureftpd",
    "wuftpd",
    "filezilla",
})

# ── SSH token set (single source of truth) ──────────────────────────────────
_SSH_TOKENS: tuple[str, ...] = (
    "ssh",
    "sshd",
    "openssh",
    "opensshd",
    "libssh",
    "libssh2",
    "paramiko",
    "dropbear",
)

SSH_ALLOWED_SEGMENTS: frozenset[str] = frozenset(_SSH_TOKENS) | frozenset({
    "cve_2023_48795",
    "cve_2024_6387",
    "cve_2023_38408",
    "terrapin",
})

# ── Per-family allowlist for high-confidence services ────────────────────────
# When a service has a specific product identity, the module path must contain
# one of these segments even when a CVE string also matches. WEB and OTHER are
# intentionally absent — too heterogeneous for an allowlist.
FAMILY_ALLOWED_SEGMENTS: dict[ServiceFamily, frozenset[str]] = {
    ServiceFamily.SSH: SSH_ALLOWED_SEGMENTS,
    ServiceFamily.SMB: frozenset({
        "smb", "samba", "cifs", "netbios", "ms08_067", "ms17_010",
        "eternalblue", "psexec", "smbghost", "cve_2020_0796", "bluekeep",
    }),
    ServiceFamily.FTP: frozenset({
        "ftp", "vsftpd", "proftpd", "pureftpd", "pure-ftpd", "wuftpd",
        "filezilla",
    }),
    ServiceFamily.MAIL: frozenset({
        "smtp", "smtps", "imap", "imaps", "pop3", "pop3s", "exim",
        "postfix", "dovecot", "sendmail", "roundcube", "squirrelmail",
        "zimbra",
    }),
    ServiceFamily.REMOTE_ACCESS: frozenset({
        "rdp", "vnc", "telnet", "winrm", "x11", "teamviewer", "anydesk",
        "bluekeep", "cve_2019_0708",
    }),
    ServiceFamily.DATABASE: frozenset({
        "mysql", "mariadb", "postgres", "postgresql", "pgsql", "redis",
        "mongo", "mongodb", "mssql", "sqlserver", "oracle", "tns",
    }),
    ServiceFamily.DNS: frozenset({
        "dns", "bind", "dnsmasq", "unbound", "named", "cve_2020_1350",
    }),
    ServiceFamily.SNMP: frozenset({
        "snmp", "net_snmp", "cve_2017_6730", "cve_2002_0012",
    }),
    ServiceFamily.LDAP: frozenset({
        "ldap", "openldap", "ad_ldap", "cve_2023_44487",
    }),
    ServiceFamily.NTP: frozenset({
        "ntp", "ntpd", "chrony", "cve_2016_9316", "cve_2016_7439",
        "cve_2016_7438", "cve_2016_7437", "cve_2016_7436",
    }),
}

# Disallowed path segments per service family (when no explicit CVE matches)
FAMILY_BLOCKED_SEGMENTS: dict[ServiceFamily, frozenset[str]] = {
    ServiceFamily.SSH: frozenset({
        "http", "https", "webapp", "ftp", "tftp", "smtp", "smtps", "imap",
        "pop3", "smb", "netbios", "rdp", "vnc", "telnet", "winrm", "snmp",
        "ldap", "dns", "mysql", "postgres", "postgresql", "redis", "mongo",
        "mongodb", "mssql", "oracle", "antivirus", "fileformat", "browser",
        "lp", "lpd", "cups",
    }),
    ServiceFamily.WEB: frozenset({
        "ssh", "ftp", "tftp", "smb", "netbios", "rdp", "vnc", "telnet",
        "snmp", "mysql", "postgres", "postgresql", "redis", "mongo",
        "mongodb", "mssql", "oracle", "antivirus",
    }),
    ServiceFamily.DATABASE: frozenset({
        "ssh", "ftp", "tftp", "smb", "netbios", "rdp", "vnc", "telnet",
        "snmp", "browser", "antivirus", "fileformat",
    }),
    ServiceFamily.FTP: frozenset({
        "ssh", "http", "https", "webapp", "smb", "netbios", "rdp", "vnc",
        "telnet", "snmp", "mysql", "postgres", "postgresql", "redis",
        "mongo", "mongodb", "browser", "antivirus", "fileformat",
    }),
    ServiceFamily.MAIL: frozenset({
        "ssh", "ftp", "tftp", "smb", "netbios", "rdp", "vnc", "telnet",
        "snmp", "mysql", "postgres", "postgresql", "redis", "mongo",
        "mongodb", "browser", "antivirus", "fileformat",
    }),
    ServiceFamily.SMB: frozenset({
        "ssh", "ftp", "tftp", "rdp", "vnc", "telnet", "snmp", "mysql",
        "postgres", "postgresql", "redis", "mongo", "mongodb", "browser",
        "antivirus", "fileformat",
    }),
    ServiceFamily.REMOTE_ACCESS: frozenset({
        "ssh", "ftp", "tftp", "smb", "netbios", "snmp", "mysql",
        "postgres", "postgresql", "redis", "mongo", "mongodb", "browser",
        "antivirus", "fileformat",
    }),
    ServiceFamily.DNS: frozenset({
        "ssh", "ftp", "tftp", "smb", "netbios", "rdp", "vnc", "telnet",
        "snmp", "mysql", "postgres", "postgresql", "redis", "mongo",
        "mongodb", "mssql", "oracle", "browser", "antivirus", "fileformat",
    }),
    ServiceFamily.SNMP: frozenset({
        "ssh", "ftp", "tftp", "smb", "netbios", "rdp", "vnc", "telnet",
        "ldap", "dns", "mysql", "postgres", "postgresql", "redis", "mongo",
        "mongodb", "mssql", "oracle", "browser", "antivirus", "fileformat",
    }),
    ServiceFamily.LDAP: frozenset({
        "ssh", "ftp", "tftp", "smb", "netbios", "rdp", "vnc", "telnet",
        "snmp", "dns", "mysql", "postgres", "postgresql", "redis", "mongo",
        "mongodb", "mssql", "oracle", "browser", "antivirus", "fileformat",
    }),
    ServiceFamily.NTP: frozenset({
        "ssh", "ftp", "tftp", "smb", "netbios", "rdp", "vnc", "telnet",
        "snmp", "ldap", "dns", "mysql", "postgres", "postgresql", "redis",
        "mongo", "mongodb", "mssql", "oracle", "browser", "antivirus",
        "fileformat",
    }),
}

PLATFORM_PREFIX_BLOCKLIST: dict[str, tuple[str, ...]] = {
    "linux": (
        "exploit/aix/",
        "exploit/bsdi/",
        "exploit/freebsd/",
        "exploit/netware/",
        "exploit/openbsd/",
        "exploit/osx/",
        "exploit/apple_ios/",
        "exploit/android/",
        "exploit/solaris/",
        "exploit/windows/",
        "exploit/hpux/",
    ),
    "windows": (
        "exploit/aix/",
        "exploit/bsdi/",
        "exploit/freebsd/",
        "exploit/netware/",
        "exploit/openbsd/",
        "exploit/osx/",
        "exploit/apple_ios/",
        "exploit/android/",
        "exploit/solaris/",
        "exploit/linux/",
        "exploit/hpux/",
    ),
    "osx": (
        "exploit/aix/",
        "exploit/bsdi/",
        "exploit/freebsd/",
        "exploit/netware/",
        "exploit/openbsd/",
        "exploit/apple_ios/",
        "exploit/android/",
        "exploit/solaris/",
        "exploit/windows/",
        "exploit/linux/",
        "exploit/hpux/",
    ),
    "bsd": (
        "exploit/aix/",
        "exploit/android/",
        "exploit/apple_ios/",
        "exploit/linux/",
        "exploit/osx/",
        "exploit/solaris/",
        "exploit/windows/",
        "exploit/hpux/",
    ),
}

# Path-prefix → OS, used when module metadata doesn't declare a platform.
PATH_PLATFORM: dict[str, str] = {
    "exploit/linux/": "linux",
    "exploit/unix/": "linux",
    "exploit/windows/": "windows",
    "exploit/osx/": "osx",
    "exploit/freebsd/": "bsd",
    "exploit/openbsd/": "bsd",
    "exploit/netbsd/": "bsd",
    "exploit/solaris/": "solaris",
    "exploit/android/": "android",
    "exploit/apple_ios/": "osx",
    "exploit/hpux/": "hpux",
    "exploit/aix/": "aix",
    "exploit/bsdi/": "bsdi",
    "exploit/netware/": "netware",
}

DATABASE_SUBTYPES: dict[str, tuple[str, ...]] = {
    "mysql": ("mysql", "mariadb", "percona"),
    "postgres": ("postgres", "postgresql", "pgsql"),
    "redis": ("redis",),
    "mongo": ("mongo", "mongodb"),
    "mssql": ("mssql", "sqlserver"),
    "oracle": ("oracle", "tns"),
}

FAMILY_PATH_TOKENS: dict[ServiceFamily, tuple[str, ...]] = {
    ServiceFamily.WEB: (
        "/http/", "/webapp/", "apache", "nginx", "iis", "tomcat", "jetty",
        "jenkins", "grafana", "gitlab", "wordpress", "drupal", "joomla",
        "phpmyadmin", "weblogic", "jboss", "glassfish", "coldfusion",
        "struts", "spring", "express", "gunicorn", "uvicorn", "werkzeug",
    ),
    ServiceFamily.SSH: ("/ssh/",) + _SSH_TOKENS,
    ServiceFamily.SMB: (
        "/smb/", "samba", "smb", "netbios", "cifs", "ms08_067",
        "ms17_010", "eternalblue", "psexec",
    ),
    ServiceFamily.DATABASE: (
        "/mysql/", "/postgres/", "/redis/", "/mongo/", "/mssql/",
        "/oracle/", "/mariadb/", "/percona/", "sqlserver", "tns",
    ),
    ServiceFamily.FTP: (
        "/ftp/", "vsftpd", "proftpd", "pureftpd", "pure-ftpd", "wuftpd",
        "filezilla",
    ),
    ServiceFamily.MAIL: (
        "/smtp/", "/imap/", "/pop3/", "smtp", "imap", "pop3", "exim",
        "postfix", "dovecot", "sendmail", "roundcube", "squirrelmail",
        "zimbra",
    ),
    ServiceFamily.REMOTE_ACCESS: (
        "/rdp/", "/vnc/", "/telnet/", "/winrm/", "rdp", "vnc", "telnet",
        "winrm", "x11", "teamviewer", "anydesk",
    ),
    ServiceFamily.DNS: (
        "/dns/", "bind", "dnsmasq", "unbound", "named",
    ),
    ServiceFamily.SNMP: (
        "/snmp/", "snmp", "net_snmp",
    ),
    ServiceFamily.LDAP: (
        "/ldap/", "ldap", "openldap",
    ),
    ServiceFamily.NTP: (
        "/ntp/", "ntp", "ntpd", "chrony",
    ),
    ServiceFamily.OTHER: (
        "/dns/", "/snmp/", "/ldap/", "bind", "dnsmasq", "unbound",
        "named", "snmp", "openldap", "elasticsearch", "rabbitmq",
        "kafka", "docker",
    ),
}

PRODUCT_EXCLUSIVE_TOKENS: frozenset[str] = frozenset({
    "airflow", "continuum", "couchdb", "druid", "flink", "hadoop",
    "james", "superset", "apisix", "text4shell", "hbase", "hive",
    "hugegraph", "kafka", "karaf", "nifi", "ofbiz", "ranger", "solr",
    "spark", "struts", "zookeeper", "activemq", "coldfusion", "glassfish",
    "jboss", "jetty", "log4j", "spring", "weblogic", "websphere",
    "django", "flask", "laravel", "rails", "phusion", "passenger",
    "drupal", "joomla", "magento", "prestashop", "wordpress",
    "phpmyadmin", "roundcube", "squirrelmail", "webmin", "cockpit",
    "ajenti", "cpanel", "plesk", "bitbucket", "confluence", "gitlab",
    "grafana", "jenkins", "jira", "kibana", "sonarqube", "nexus",
    "artifactory", "argocd", "rancher", "kubernetes", "k8s", "traefik",
    "haproxy", "envoy", "citrix", "fortigate", "fortinet", "f5", "bigip",
    "sophos", "sonicwall", "checkpoint", "cisco", "junos", "netscaler",
    "paloalto", "pulse", "mikrotik", "ubiquiti", "unifi", "hikvision",
    "dahua", "ivanti", "zoho", "manageengine", "solarwinds", "cassandra",
    "couchbase", "memcached", "redis", "elasticsearch", "opensearch",
    "yassl", "rocketmq", "roller", "jetspeed",
})

GENERIC_PRODUCT_PATTERNS: tuple[str, ...] = (
    "golang",
    "net/http",
    "lighttpd",
    "caddy",
    "openssl",
    "unknown",
    "tcpwrapped",
)

# These CPEs identify a web runtime, not the application served over HTTP.
WEB_RUNTIME_CPE_IDENTITIES: frozenset[tuple[str, str]] = frozenset({
    ("php", "php"),
    ("golang", "go"),
    ("python", "python"),
    ("ruby", "ruby"),
    ("perl", "perl"),
    ("oracle", "jdk"),
    ("openjdk", "jdk"),
})
WEB_RUNTIME_TOKENS: frozenset[str] = frozenset({
    token for identity in WEB_RUNTIME_CPE_IDENTITIES for token in identity
})

# ── module_type / check_support normalization ───────────────────────────────
_KNOWN_MODULE_TYPES: frozenset[str] = frozenset({
    "exploit", "auxiliary", "post", "payload", "encoder", "nop", "evasion",
})

_CHECK_SUPPORT_ALIASES: dict[str, str] = {
    "yes": "supported",
    "y": "supported",
    "true": "supported",
    "1": "supported",
    "no": "unsupported",
    "n": "unsupported",
    "false": "unsupported",
    "0": "unsupported",
    "unknown": "unknown",
    "": "unknown",
}


@dataclass(frozen=True, slots=True)
class ServiceMatchProfile:
    """Normalized representation of a single open service and its matchable signals."""

    product_raw: str
    service_raw: str
    product_norm: str
    svc_lower: str
    is_ssh_service: bool
    has_specific_identity: bool
    is_generic: bool
    os_key: str
    blocked_prefixes: tuple[str, ...]
    svc_cves: frozenset[str]
    nvd_only_cves: frozenset[str]
    product_tokens: frozenset[str]
    clue_tokens: frozenset[str]
    cpe_tokens: frozenset[str]
    family_tokens: frozenset[str]
    match_tokens: frozenset[str]
    all_tokens: frozenset[str]
    svc_exclusive_tokens: frozenset[str]
    svc_db_subtype: str = ""


@dataclass(slots=True)
class ModuleEvalContext:
    """Intermediate evaluation state for a candidate module against a service."""

    module: str
    mod_lower: str
    mod_parts: frozenset[str]
    mod_meta: dict[str, Any]
    module_type: str
    matched_cves: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    matched_cpes: list[str] = field(default_factory=list)
    score: float = 0.0
    version_matched: str = ""
    version_status: str = "unknown"
    prerequisites: list[str] = field(default_factory=list)
    check_support: str = "unknown"


# ── normalization helpers ───────────────────────────────────────────────────

def _normalize_architecture(raw: str) -> str:
    value = (raw or "").strip().lower().replace("-", "_").replace(" ", "")
    aliases = {
        "amd64": "x64", "x86_64": "x64", "x86_64h": "x64",
        "i386": "x86", "i486": "x86", "i586": "x86", "i686": "x86",
        "i86pc": "x86", "armle": "arm", "armv5": "arm", "armv6": "arm",
        "armv7": "arm", "aarch64": "arm64", "armv8": "arm64",
        "ppc": "powerpc", "ppc64": "powerpc64",
    }
    return aliases.get(value, value)


def _parse_version_tuple(raw: str) -> tuple[int, ...] | None:
    match = VERSION_TOKEN_RE.fullmatch((raw or "").strip())
    if not match:
        return None
    try:
        return tuple(int(part) for part in match.group(0).lstrip("vV").split("."))
    except ValueError:
        return None


def _compare_versions(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    lhs = left + (0,) * (width - len(left))
    rhs = right + (0,) * (width - len(right))
    return (lhs > rhs) - (lhs < rhs)


def _cpe23_identity(cpe: str) -> tuple[str, str, str] | None:
    """Return (part, vendor, product) for 2.2 URI or 2.3 formatted identifiers."""
    parts = (cpe or "").strip().split(":")
    if len(parts) >= 6 and parts[0] == "cpe" and parts[1] == "2.3":
        part, vendor, product = (v.lower() for v in parts[2:5])
    elif len(parts) >= 5 and parts[0] == "cpe" and parts[1].startswith("/"):
        part, vendor, product = (parts[1][1:].lower(), parts[2].lower(), parts[3].lower())
    else:
        return None
    if not vendor or not product or vendor in ("*", "-") or product in ("*", "-"):
        return None
    return part, vendor, product


def _cpe23_identity_relaxed(cpe: str) -> tuple[str, str, str] | None:
    """Like _cpe23_identity but preserves '*' wildcards for matching."""
    parts = (cpe or "").strip().split(":")
    if len(parts) >= 6 and parts[0] == "cpe" and parts[1] == "2.3":
        part, vendor, product = (v.lower() for v in parts[2:5])
    elif len(parts) >= 5 and parts[0] == "cpe" and parts[1].startswith("/"):
        part, vendor, product = (parts[1][1:].lower(), parts[2].lower(), parts[3].lower())
    else:
        return None
    if not product or product == "-":
        return None
    return part, vendor or "*", product


def _cpe_identity_match(a: tuple[str, str, str], b: tuple[str, str, str]) -> bool:
    """Match two relaxed CPE identities, treating '*' as wildcard on either side."""
    if not a or not b:
        return False
    for x, y in zip(a, b):
        if x != "*" and y != "*" and x != y:
            return False
    return True


def _cpe_version(cpe: str) -> str:
    parts = (cpe or "").strip().split(":")
    if len(parts) >= 6 and parts[0:2] == ["cpe", "2.3"]:
        return parts[5]
    if len(parts) >= 5 and parts[0] == "cpe" and parts[1].startswith("/"):
        return parts[4]
    return ""


def _iter_nvd_cpes(record: dict[str, Any]) -> Iterable[str]:
    """Yield every CPE found in a record, including nested configurations/cpeMatch."""
    for cpe in record.get("cpes") or []:
        yield str(cpe)
    for conf in record.get("configurations") or []:
        if not isinstance(conf, dict):
            continue
        for node in conf.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            for match in node.get("cpeMatch") or []:
                if isinstance(match, dict) and match.get("criteria"):
                    yield str(match["criteria"])


def _version_in_nvd_ranges(
    version_str: str,
    nvd_record: dict[str, Any],
    service_cpes: list[str] | None = None,
) -> bool:
    obs = _parse_version_tuple(version_str)
    if not obs:
        return False

    service_ids = [
        identity
        for identity in (_cpe23_identity_relaxed(cpe) for cpe in (service_cpes or []))
        if identity
    ]
    if not service_ids:
        return False

    ranges = nvd_record.get("version_ranges") or []
    if len(ranges) > 256:
        ranges = ranges[:256]

    for cpe in _iter_nvd_cpes(nvd_record):
        identity = _cpe23_identity_relaxed(cpe)
        if not identity:
            continue
        if not any(_cpe_identity_match(identity, sid) for sid in service_ids):
            continue
        cpe_version = _parse_version_tuple(_cpe_version(cpe))
        if cpe_version and _compare_versions(obs, cpe_version) == 0:
            return True

    for bounds in ranges:
        if not isinstance(bounds, dict):
            continue
        criteria = _cpe23_identity_relaxed(str(bounds.get("criteria") or ""))
        if not criteria or not any(_cpe_identity_match(criteria, sid) for sid in service_ids):
            continue

        start_inc = _parse_version_tuple(str(bounds.get("versionStartIncluding") or ""))
        start_exc = _parse_version_tuple(str(bounds.get("versionStartExcluding") or ""))
        end_inc = _parse_version_tuple(str(bounds.get("versionEndIncluding") or ""))
        end_exc = _parse_version_tuple(str(bounds.get("versionEndExcluding") or ""))

        if start_inc and _compare_versions(obs, start_inc) < 0:
            continue
        if start_exc and _compare_versions(obs, start_exc) <= 0:
            continue
        if end_inc and _compare_versions(obs, end_inc) > 0:
            continue
        if end_exc and _compare_versions(obs, end_exc) >= 0:
            continue
        if any((start_inc, start_exc, end_inc, end_exc)):
            return True
    return False


def _version_range_status(
    version_str: str,
    nvd_records: list[dict[str, Any]],
    service_cpes: list[str],
) -> str:
    obs = _parse_version_tuple(version_str)
    if not obs:
        return "unknown"
    service_ids = [
        identity
        for identity in (_cpe23_identity_relaxed(cpe) for cpe in service_cpes)
        if identity
    ]
    if not service_ids:
        return "unknown"

    for record in nvd_records:
        for cpe in _iter_nvd_cpes(record):
            identity = _cpe23_identity_relaxed(cpe)
            if not identity:
                continue
            if any(_cpe_identity_match(identity, sid) for sid in service_ids):
                exact_version = _parse_version_tuple(_cpe_version(cpe))
                if exact_version and obs == exact_version:
                    return "affected"

    has_applicable_range = False
    for record in nvd_records:
        ranges = record.get("version_ranges") or []
        if len(ranges) > 256:
            ranges = ranges[:256]
        for bounds in ranges:
            if not isinstance(bounds, dict):
                continue
            criteria = _cpe23_identity_relaxed(str(bounds.get("criteria") or ""))
            if not criteria or not any(_cpe_identity_match(criteria, sid) for sid in service_ids):
                continue
            has_applicable_range = True
            if _version_in_nvd_ranges(version_str, {"version_ranges": [bounds]}, service_cpes):
                return "affected"
    return "outside_range" if has_applicable_range else "unknown"


def assess_cve_applicability(
    service: PortService,
    nvd_record: dict[str, Any] | None,
) -> dict[str, Any]:
    """Assess NVD CPE/version applicability without treating a CVE clue as confirmation."""
    record = nvd_record if isinstance(nvd_record, dict) else {}
    service_ids = {
        identity
        for identity in (_cpe23_identity_relaxed(cpe) for cpe in service.cpe)
        if identity
    }
    if not record:
        return {
            "status": "unresolved",
            "identity": "unknown",
            "version": "unknown",
            "evidence": ["No NVD record was available."],
        }
    if not service_ids:
        return {
            "status": "unknown_product",
            "identity": "unknown",
            "version": "unknown",
            "evidence": ["The service has no parseable CPE identity."],
        }

    criteria = list(_iter_nvd_cpes(record))
    criteria.extend(
        str(item.get("criteria") or "")
        for item in (record.get("version_ranges") or [])
        if isinstance(item, dict) and item.get("criteria")
    )
    exact_matches: list[str] = []
    ambiguous_matches: list[str] = []
    for raw_cpe in criteria:
        identity = _cpe23_identity_relaxed(raw_cpe)
        if not identity:
            continue
        for service_id in service_ids:
            if not _cpe_identity_match(identity, service_id):
                continue
            if all(value not in ("*", "-") for value in identity + service_id):
                exact_matches.append(raw_cpe)
            else:
                ambiguous_matches.append(raw_cpe)

    if not exact_matches:
        if ambiguous_matches:
            return {
                "status": "ambiguous_product_match",
                "identity": "ambiguous",
                "version": "unknown",
                "evidence": [
                    "NVD CPE criteria use wildcard product identity; applicability is not established."
                ],
            }
        return {
            "status": "product_mismatch",
            "identity": "mismatch",
            "version": "unknown",
            "evidence": ["NVD vulnerable CPE identity does not match the observed service CPE."],
        }

    matched_identities = {
        identity
        for raw_cpe in exact_matches
        if (identity := _cpe23_identity_relaxed(raw_cpe)) is not None
    }
    exact_criteria = [
        raw_cpe
        for raw_cpe in criteria
        if (identity := _cpe23_identity_relaxed(raw_cpe)) is not None
        and identity in matched_identities
    ]
    filtered_record: dict[str, Any] = {
        "cpes": [
            raw for raw in exact_criteria
            if not any(
                isinstance(bounds, dict) and str(bounds.get("criteria") or "") == raw
                for bounds in (record.get("version_ranges") or [])
            )
        ],
        "version_ranges": [
            bounds for bounds in (record.get("version_ranges") or [])
            if isinstance(bounds, dict) and str(bounds.get("criteria") or "") in exact_criteria
        ],
    }
    observed_version = service.version.strip()
    if not observed_version:
        observed_version = next(
            (
                version
                for cpe in service.cpe
                if (version := _cpe_version(cpe)) not in ("", "*", "-")
            ),
            "",
        )
    if not observed_version:
        return {
            "status": "possible_applicability",
            "identity": "exact",
            "version": "unknown",
            "evidence": ["Product CPE identity matches NVD, but no precise version was observed."],
        }
    version_status = _version_range_status(
        observed_version,
        [filtered_record],
        service.cpe,
    )
    if version_status == "affected":
        status = "potentially_applicable"
        detail = f"Observed version {observed_version} falls within the matched NVD CPE criteria."
    elif version_status == "outside_range":
        status = "outside_affected_range"
        detail = f"Observed version {observed_version} is outside the matched NVD affected ranges."
    else:
        status = "possible_applicability"
        detail = f"NVD product identity matches, but version {observed_version} could not be resolved."
    return {
        "status": status,
        "identity": "exact",
        "version": version_status,
        "observed_version": observed_version,
        "matched_cpes": list(dict.fromkeys(exact_matches))[:10],
        "evidence": [detail],
    }


def _detect_db_subtype(text: str) -> str:
    lower = (text or "").lower()
    for subtype, tokens in DATABASE_SUBTYPES.items():
        if any(tok in lower for tok in tokens):
            return subtype
    return ""


def _infer_host_os_key(target: HostTarget) -> str:
    os_text = target.os_name.lower()
    if any(k in os_text for k in ("freebsd", "openbsd", "netbsd", "dragonfly")):
        return "bsd"
    if any(k in os_text for k in (
        "linux", "ubuntu", "debian", "kali", "centos", "fedora", "arch",
        "rhel", "alpine",
    )):
        return "linux"
    if "windows" in os_text:
        return "windows"
    if any(k in os_text for k in ("darwin", "mac os", "osx", "macos")):
        return "osx"
    return ""


def _is_cdn_edge_service(svc: PortService) -> bool:
    """Recognize edge proxies/CDNs so their fingerprints do not drive origin exploits."""
    evidence = " ".join((svc.product, svc.service_name, svc.extrainfo)).lower()
    evidence += " " + " ".join(
        clue.value.lower()
        for clue in svc.clues
        if clue.kind in {"banner", "http_header", "product"}
    )
    return any(name in evidence for name in (
        "cloudflare", "akamai", "fastly", "cloudfront", "imperva", "incapsula",
        "sucuri", "azure front door", "google frontend", "cdn",
    ))


def _infer_os_from_services(target: HostTarget) -> str:
    """Infer an OS only from unambiguous platform-specific fingerprints."""
    cpe_os_keys: set[str] = set()
    for svc in target.ports.values():
        for cpe in svc.cpe:
            cpe_l = cpe.lower()
            if any(t in cpe_l for t in (":o:freebsd:", ":o:openbsd:", ":o:netbsd:", ":o:dragonfly:")):
                cpe_os_keys.add("bsd")
            if ":o:linux:" in cpe_l or ":o:canonical:" in cpe_l or ":o:debian:" in cpe_l:
                cpe_os_keys.add("linux")
            if ":o:microsoft:windows" in cpe_l:
                cpe_os_keys.add("windows")
            if ":o:apple:mac_os" in cpe_l or ":o:apple:macos" in cpe_l:
                cpe_os_keys.add("osx")
    if len(cpe_os_keys) == 1:
        return next(iter(cpe_os_keys))
    if len(cpe_os_keys) > 1:
        return ""

    bsd_signals = ("freebsd", "openbsd", "netbsd", "dragonfly")
    linux_signals = (
        "ubuntu", "debian", "centos", "fedora", "rhel", "alpine",
        "arch linux", "kali linux", "linux",
    )
    windows_signals = (
        "windows", "iis", "ms sql", "mssql", "sql server", "exchange",
        "sharepoint", "winrm", "active directory", "ms-wbt-server",
    )
    macos_signals = ("darwin", "macos", "mac os")

    all_text = " ".join(
        f"{svc.product} {svc.version} {svc.service_name} {svc.extrainfo or ''}"
        for svc in target.ports.values()
    ).lower()

    if any(signal in all_text for signal in bsd_signals):
        return "bsd"

    scores = {
        "bsd": sum(1 for s in bsd_signals if s in all_text),
        "linux": sum(1 for s in linux_signals if s in all_text),
        "windows": sum(1 for s in windows_signals if s in all_text),
        "osx": sum(1 for s in macos_signals if s in all_text),
    }
    ordered = sorted(scores.items(), key=lambda item: item[1], reverse=True)
    if not ordered or ordered[0][1] < 2:
        return ""
    if len(ordered) > 1 and ordered[0][1] == ordered[1][1]:
        return ""
    return ordered[0][0]


def _is_generic_product(product_norm: str) -> bool:
    return any(pat in product_norm for pat in GENERIC_PRODUCT_PATTERNS)


@lru_cache(maxsize=8192)
def _cached_module_segments(mod_lower: str) -> frozenset[str]:
    return frozenset(seg for seg in MODULE_PART_SPLIT_RE.split(mod_lower) if seg)


def _token_in_mod(token: str, mod_lower: str, mod_parts: frozenset[str] | None = None) -> bool:
    """True when token appears as a complete path/word segment in mod_lower."""
    if not token or token not in mod_lower:
        return False
    if "/" in token:
        return token in mod_lower
    parts = mod_parts if mod_parts is not None else _cached_module_segments(mod_lower)
    return token in parts


def _matching_module_tokens(
    match_tokens: Iterable[str],
    mod_lower: str,
    mod_parts: frozenset[str],
) -> list[str]:
    return sorted(tok for tok in match_tokens if _token_in_mod(tok, mod_lower, mod_parts))


def _tokens_from_text(text: str, min_len: int = 3) -> set[str]:
    if not text or len(text) > MAX_CLUE_LEN:
        return set()
    return {
        tok for tok in SEGMENT_SPLIT_RE.split(text.lower())
        if (
            len(tok) >= min_len
            and tok not in STOPWORDS
            and not (tok.isdigit() and len(tok) == 4 and tok.startswith(("19", "20")))
        )
    }


def _extract_clue_tokens(svc: PortService) -> set[str]:
    tokens: set[str] = set()
    for clue in svc.clues:
        if clue.kind not in CLUE_TOKEN_KINDS or not clue.value:
            continue
        tokens |= _tokens_from_text(str(clue.value), min_len=3)

    for script_id, output in (svc.nse_scripts or {}).items():
        if script_id in CLUE_NSE_SCRIPTS and output and len(str(output)) <= MAX_NSE_LEN:
            tokens |= _tokens_from_text(str(output), min_len=3)

    if svc.extrainfo:
        tokens |= _tokens_from_text(str(svc.extrainfo), min_len=3)

    return tokens


def _is_non_web_http_module(svc: PortService, mod_lower: str) -> bool:
    if svc.family == ServiceFamily.WEB:
        return False
    if svc.service_name.lower() in ("http", "https", "http-alt", "https-alt"):
        return False
    return "/http/" in mod_lower or "/webapp/" in mod_lower


def _normalize_check_support(raw: str) -> str:
    val = str(raw or "").strip().lower()
    if val in ("supported", "unsupported", "unknown"):
        return val
    return _CHECK_SUPPORT_ALIASES.get(val, "unknown")


def _normalize_module_type(raw: str, mod_lower: str) -> str:
    val = str(raw or "").strip().lower()
    if val in _KNOWN_MODULE_TYPES:
        return val
    if not val and "/" in mod_lower:
        head = mod_lower.split("/", 1)[0]
        return head if head in _KNOWN_MODULE_TYPES else ""
    return val


def _normalize_metadata_map(metadata_map: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Case + trailing-slash tolerant metadata index."""
    out: dict[str, dict[str, Any]] = {}
    for k, v in (metadata_map or {}).items():
        out[str(k).strip().rstrip("/").lower()] = v
    return out


def _redact(text: str, maxlen: int = 120) -> str:
    s = str(text or "")
    return s[:maxlen] + ("…" if len(s) > maxlen else "")


class StrictCandidateMatcher:
    """Matches service clues and NVD data to Metasploit modules without noisy cross-product matches."""

    def __init__(
        self,
        max_candidates_per_port: int = 5,
        debug: bool | None = None,
        min_score: float = 20.0,
    ) -> None:
        self.max_candidates_per_port = max(1, int(max_candidates_per_port))
        self.min_score = max(0.0, float(min_score))
        if debug is None:
            debug = os.environ.get("STRICT_MATCHER_DEBUG", "").strip() in ("1", "true", "yes", "on")
        self.debug = bool(debug)

    # ── debug helpers ───────────────────────────────────────────────────────
    def _dbg(self, msg: str) -> None:
        if self.debug:
            print(f"[matcher] {msg}")

    def _dbg_reject(self, module: str, reason: str) -> None:
        if self.debug:
            print(f"[matcher] REJECT {module}: {reason}")

    # ── static helpers ──────────────────────────────────────────────────────
    @staticmethod
    def _extract_module_cves(module_path: str) -> list[str]:
        text = module_path or ""
        found = [m.group(0).upper() for m in CVE_RE.finditer(text)]
        found.extend(
            f"CVE-{match.group(1)}-{match.group(2)}"
            for match in CVE_MODULE_PATH_RE.finditer(text)
        )
        return list(dict.fromkeys(found))

    @staticmethod
    def _cpe_product_tokens(cpe_list: Iterable[str]) -> set[str]:
        """Extract vendor + product tokens from CPE identifiers (URI or 2.3)."""
        tokens: set[str] = set()
        for cpe in cpe_list:
            identity = _cpe23_identity(str(cpe))
            if not identity:
                continue
            _, vendor, product = identity
            for val in (vendor, product):
                if val and val not in ("*", "-") and val not in STOPWORDS:
                    tokens.add(val)
        return tokens

    # ── profile building ────────────────────────────────────────────────────
    def _build_service_profile(self, target: HostTarget, svc: PortService) -> ServiceMatchProfile:
        nse_cves = [c.upper() for c in (svc.nse_cves or [])]
        clue_cves: list[str] = []
        cve_sources: dict[str, set[str]] = {}
        for cl in svc.clues or []:
            if cl.kind == "cve" and cl.value:
                normalized = [m.upper() for m in CVE_RE.findall(str(cl.value))]
                clue_cves.extend(normalized)
                for cve in normalized:
                    cve_sources.setdefault(cve, set()).add(cl.source)
        svc_cves = frozenset(nse_cves + clue_cves)
        nvd_only_cves = frozenset(
            cve
            for cve, sources in cve_sources.items()
            if sources == {"nvd_cpe"} and cve not in nse_cves
        )

        product_raw = (svc.product or "").strip()
        service_raw = (svc.service_name or "").strip()
        product_norm = (product_raw or service_raw).lower()
        svc_lower = f"{service_raw} {product_raw} {svc.extrainfo or ''}".lower()
        is_ssh_service = svc.family == ServiceFamily.SSH or "ssh" in svc_lower

        has_specific_identity = bool(
            product_raw or (service_raw and service_raw.lower() not in ("unknown", "tcpwrapped"))
        )
        is_generic = _is_generic_product(product_norm)

        product_tokens = frozenset(
            tok for tok in SEGMENT_SPLIT_RE.split(product_norm)
            if len(tok) >= 3 and tok not in STOPWORDS
        )
        clue_tokens = frozenset(_extract_clue_tokens(svc))
        cpe_tokens = frozenset(self._cpe_product_tokens(svc.cpe or []))
        family_tokens = frozenset(FAMILY_PATH_TOKENS.get(svc.family, ()))

        os_key = (
            _infer_host_os_key(target)
            if target.os_name and (target.os_accuracy >= 80 or target.os_accuracy == 0)
            else ""
        ) or _infer_os_from_services(target)
        blocked_prefixes = (
            PLATFORM_PREFIX_BLOCKLIST.get("", ())
            + PLATFORM_PREFIX_BLOCKLIST.get(os_key, ())
        )

        svc_db_subtype = (
            _detect_db_subtype(f"{service_raw} {product_raw}")
            if svc.family == ServiceFamily.DATABASE
            else ""
        )
        subtype_tokens = (
            frozenset(DATABASE_SUBTYPES.get(svc_db_subtype, ()))
            if svc_db_subtype
            else frozenset()
        )
        match_tokens = product_tokens | subtype_tokens
        all_tokens = match_tokens | clue_tokens

        identity_blob = f"{product_norm} {' '.join(sorted(clue_tokens))}"
        identity_parts = set(SEGMENT_SPLIT_RE.split(identity_blob))
        svc_exclusive_tokens = frozenset(
            t for t in PRODUCT_EXCLUSIVE_TOKENS if t in identity_parts
        )

        return ServiceMatchProfile(
            product_raw=product_raw,
            service_raw=service_raw,
            product_norm=product_norm,
            svc_lower=svc_lower,
            is_ssh_service=is_ssh_service,
            has_specific_identity=has_specific_identity,
            is_generic=is_generic,
            os_key=os_key,
            blocked_prefixes=blocked_prefixes,
            svc_cves=svc_cves,
            nvd_only_cves=nvd_only_cves,
            product_tokens=product_tokens,
            clue_tokens=clue_tokens,
            cpe_tokens=cpe_tokens,
            family_tokens=family_tokens,
            match_tokens=match_tokens,
            all_tokens=all_tokens,
            svc_exclusive_tokens=svc_exclusive_tokens,
            svc_db_subtype=svc_db_subtype,
        )

    # ── CVE resolution (explicit module references) ─────────────────────────
    def _precompute_applicable_nvd_cves(
        self,
        profile: ServiceMatchProfile,
        nvd_map: dict[str, dict[str, Any]],
        service: PortService,
    ) -> set[str]:
        """Return NVD-only CVEs confirmed against this service's product and version."""
        applicable_cves: set[str] = set()
        for cve in profile.svc_cves:
            rec = nvd_map.get(cve)
            if not rec:
                continue
            applicability = assess_cve_applicability(service, rec)
            if applicability["status"] == "potentially_applicable":
                applicable_cves.add(cve)
        return applicable_cves

    def _resolve_matched_cves(
        self,
        profile: ServiceMatchProfile,
        ctx: ModuleEvalContext,
        applicable_nvd_cves: set[str],
    ) -> list[str]:
        mod_cves = sorted(
            set(self._extract_module_cves(ctx.module))
            | {
                str(cve).upper()
                for cve in (ctx.mod_meta.get("cves") or [])
                if CVE_RE.fullmatch(str(cve))
            }
        )
        matched = []
        for cve in mod_cves:
            if cve not in profile.svc_cves:
                continue
            if cve in profile.nvd_only_cves and cve not in applicable_nvd_cves:
                continue
            matched.append(cve)
        return matched

    # ── guards ──────────────────────────────────────────────────────────────
    def _passes_hard_guards(
        self,
        target: HostTarget,
        svc: PortService,
        profile: ServiceMatchProfile,
        ctx: ModuleEvalContext,
    ) -> bool:
        has_cve = bool(ctx.matched_cves)

        # 1. Example/sample modules
        if ctx.mod_lower.startswith("exploit/example"):
            self._dbg_reject(ctx.module, "example path")
            return False
        if ctx.mod_parts & EXAMPLE_PATH_SEGMENTS:
            self._dbg_reject(ctx.module, "example/sample segment")
            return False

        # 2. Local session modules
        if ctx.module_type == "local" and not has_cve:
            self._dbg_reject(ctx.module, "local module without CVE")
            return False

        # 3. Per-family allowlist (applies when a specific product is known)
        if profile.has_specific_identity:
            allowlist = FAMILY_ALLOWED_SEGMENTS.get(svc.family)
            if allowlist and not any(
                _token_in_mod(tok, ctx.mod_lower, ctx.mod_parts) for tok in allowlist
            ):
                self._dbg_reject(
                    ctx.module,
                    f"{svc.family.value} service: module path lacks family token",
                )
                return False

        # 3b. SSH noise blacklist (second layer)
        if profile.is_ssh_service:
            if any(
                _token_in_mod(tok, ctx.mod_lower, ctx.mod_parts)
                for tok in NON_SSH_NOISE_TOKENS
            ):
                self._dbg_reject(ctx.module, "SSH service: noise token in path")
                return False

        # 4. Family-blocked segments
        blocked_family_segs = FAMILY_BLOCKED_SEGMENTS.get(svc.family, frozenset())
        if blocked_family_segs and (ctx.mod_parts & blocked_family_segs):
            self._dbg_reject(ctx.module, f"family-blocked segment for {svc.family.value}")
            return False

        # 5. Platform compatibility (metadata + path-derived fallback)
        declared_platforms = {
            str(p).strip().lower()
            for p in (ctx.mod_meta.get("platforms") or [])
            if str(p).strip()
        }
        if not declared_platforms:
            for prefix, plat in PATH_PLATFORM.items():
                if ctx.mod_lower.startswith(prefix):
                    declared_platforms.add(plat)
                    break
        known_platforms = {
            "linux": {"linux", "unix"},
            "bsd": {"bsd", "freebsd", "openbsd", "netbsd"},
            "windows": {"windows", "win", "win32", "win64"},
            "osx": {"osx", "macos", "darwin"},
        }
        recognized = declared_platforms & {
            "linux", "unix", "bsd", "freebsd", "openbsd", "netbsd",
            "windows", "win", "win32", "win64", "osx", "macos", "darwin",
        }
        compatible = known_platforms.get(profile.os_key, set())
        if compatible and recognized and not (declared_platforms & compatible):
            self._dbg_reject(ctx.module, "platform metadata incompatible")
            return False

        # 6. Architecture compatibility
        declared_arches = {
            _normalize_architecture(str(arch))
            for arch in (ctx.mod_meta.get("architectures") or [])
            if str(arch).strip()
        }
        host_arch = (
            _normalize_architecture(target.architecture)
            if target.architecture and target.architecture_accuracy >= 80
            else ""
        )
        if host_arch and declared_arches and host_arch not in declared_arches:
            self._dbg_reject(ctx.module, "architecture incompatible")
            return False

        # 7. OS path-prefix blocklist
        if profile.blocked_prefixes:
            if any(ctx.mod_lower.startswith(p) for p in profile.blocked_prefixes):
                self._dbg_reject(ctx.module, "OS path prefix blocklisted")
                return False

        # 8. Product-exclusive mismatch (segment-aware)
        mod_exclusive = {t for t in PRODUCT_EXCLUSIVE_TOKENS if t in ctx.mod_parts}
        if mod_exclusive and not (mod_exclusive & profile.svc_exclusive_tokens):
            self._dbg_reject(ctx.module, f"exclusive token mismatch {sorted(mod_exclusive)}")
            return False

        # 9. HTTP module vs non-HTTP service
        if _is_non_web_http_module(svc, ctx.mod_lower):
            self._dbg_reject(ctx.module, "HTTP module against non-HTTP service")
            return False

        # 10. DB sub-type mismatch
        if svc.family == ServiceFamily.DATABASE and profile.svc_db_subtype:
            mod_db_subtype = _detect_db_subtype(ctx.mod_lower)
            if mod_db_subtype != profile.svc_db_subtype:
                self._dbg_reject(ctx.module, "DB subtype mismatch")
                return False

        return True

    # ── main entry points ───────────────────────────────────────────────────
    def match_port(
        self,
        target: HostTarget,
        svc: PortService,
        modules: Iterable[str],
        nvd_by_cve: dict[str, dict[str, Any]] | None = None,
        module_metadata: dict[str, dict[str, Any]] | None = None,
    ) -> list[CandidateModule]:
        if svc.state != "open":
            return []
        if _is_cdn_edge_service(svc):
            self._dbg(f"skip {target.ip}:{svc.port}: CDN/edge fingerprint; origin evidence required")
            return []

        nvd_map = nvd_by_cve or {}
        metadata_map = _normalize_metadata_map(module_metadata or {})
        profile = self._build_service_profile(target, svc)
        applicable_nvd_cves = self._precompute_applicable_nvd_cves(
            profile, nvd_map, svc
        )

        self._dbg(
            f"profile {target.ip}:{svc.port} family={svc.family.value} "
            f"product='{_redact(profile.product_raw)}' ssh={profile.is_ssh_service} "
            f"os={profile.os_key or '-'} svc_cves={sorted(profile.svc_cves)} "
            f"product_tokens={sorted(profile.product_tokens)} "
            f"clue_tokens={sorted(profile.clue_tokens)[:8]} "
            f"min_score={self.min_score:.2f}"
        )

        candidates: list[CandidateModule] = []
        service_cpe_ids = [
            identity for identity in (_cpe23_identity(cpe) for cpe in (svc.cpe or []))
            if identity
        ]
        runtime_only_cpe = bool(
            svc.family == ServiceFamily.WEB
            and not profile.product_raw
            and service_cpe_ids
            and len(service_cpe_ids) == len(svc.cpe or [])
            and all(
                (vendor, product) in WEB_RUNTIME_CPE_IDENTITIES
                for _, vendor, product in service_cpe_ids
            )
        )

        for raw_mod in modules:
            mod = str(raw_mod or "").strip()
            if not mod:
                continue
            mod_lower = mod.lower()
            mod_parts = _cached_module_segments(mod_lower)
            mod_meta = metadata_map.get(mod_lower, metadata_map.get(mod.rstrip("/").lower(), {}))
            module_type = _normalize_module_type(
                str(mod_meta.get("module_type") or ""), mod_lower
            )
            check_support = _normalize_check_support(str(mod_meta.get("check_support") or ""))

            ctx = ModuleEvalContext(
                module=mod,
                mod_lower=mod_lower,
                mod_parts=mod_parts,
                mod_meta=mod_meta,
                module_type=module_type,
                check_support=check_support,
            )
            ctx.matched_cves = self._resolve_matched_cves(
                profile, ctx, applicable_nvd_cves
            )

            if not self._passes_hard_guards(target, svc, profile, ctx):
                continue

            product_hit_tokens = _matching_module_tokens(
                profile.match_tokens, mod_lower, mod_parts,
            )
            clue_hit_tokens = _matching_module_tokens(
                profile.clue_tokens, mod_lower, mod_parts,
            )
            if svc.family == ServiceFamily.WEB:
                clue_hit_tokens = [
                    token for token in clue_hit_tokens
                    if token not in WEB_RUNTIME_TOKENS
                ]
            token_hit_count = len(product_hit_tokens)
            clue_hit_count = len(clue_hit_tokens)
            specific_clue_hit = any(
                token not in profile.product_tokens
                and token not in WEB_RUNTIME_TOKENS
                for token in clue_hit_tokens
            )
            module_cpes = [] if runtime_only_cpe else [
                cpe for cpe in (svc.cpe or [])
                if any(
                    len(token) >= 3
                    and _token_in_mod(token, ctx.mod_lower, ctx.mod_parts)
                    for token in self._cpe_product_tokens([cpe])
                )
            ]
            product_hit = bool(token_hit_count > 0 or module_cpes)
            clue_hit = bool(clue_hit_count > 0)
            family_hit = bool(
                profile.family_tokens
                and (
                    (profile.family_tokens & mod_parts)
                    or any(tok in mod_lower for tok in profile.family_tokens if "/" in tok)
                )
            )

            # Identity gate
            if profile.has_specific_identity:
                if not ctx.matched_cves and not product_hit and not clue_hit:
                    self._dbg_reject(
                        ctx.module,
                        f"identity gate (product_hit={product_hit} "
                        f"clue_hit={clue_hit} family_hit={family_hit})",
                    )
                    continue
                if (
                    profile.is_generic
                    and not ctx.matched_cves
                    and not clue_hit
                    and token_hit_count < 2
                ):
                    self._dbg_reject(ctx.module, "generic product gate")
                    continue
            elif not ctx.matched_cves and not product_hit and not clue_hit:
                self._dbg_reject(ctx.module, "no identity and no evidence")
                continue

            # Scoring
            if ctx.matched_cves:
                ctx.score += 40.0 * len(ctx.matched_cves)
                explicit_module_cves = set(self._extract_module_cves(ctx.module)) | {
                    str(cve).upper()
                    for cve in (ctx.mod_meta.get("cves") or [])
                    if CVE_RE.fullmatch(str(cve))
                }
                for cve in ctx.matched_cves:
                    basis = (
                        "module CVE reference"
                        if cve in explicit_module_cves
                        else "module product tokens aligned with NVD CPE identity"
                    )
                    ctx.reasons.append(f"CVE {cve}: {basis}")

            if product_hit:
                ctx.score += 30.0 + max(0, token_hit_count - 1) * 5.0
                ctx.reasons.append(
                    f"Product/CPE aligned with '{svc.product or svc.service_name}' "
                    f"({token_hit_count} token(s))"
                )
            elif clue_hit:
                ctx.score += 20.0 + min(max(clue_hit_count - 1, 0) * 5.0, 10.0)
                ctx.reasons.append(f"Clue/NSE tokens aligned: {', '.join(clue_hit_tokens)}")
            elif family_hit:
                ctx.score += 20.0
                ctx.reasons.append(f"Service family '{svc.family.value}' aligned")

            ctx.matched_cpes.extend(module_cpes)
            if ctx.matched_cpes:
                ctx.score += 10.0
                ctx.reasons.append(f"CPE evidence: {ctx.matched_cpes[0]}")

            if svc.version:
                relevant_records = [
                    nvd_map[cve] for cve in ctx.matched_cves if cve in nvd_map
                ]
                ctx.version_status = _version_range_status(
                    svc.version, relevant_records, svc.cpe or []
                )
                if ctx.version_status == "affected":
                    ctx.score += 25.0
                    ctx.version_matched = svc.version.strip()
                    ctx.reasons.append(
                        f"Version '{svc.version.strip()}' confirmed by NVD CPE affected range"
                    )
                elif ctx.version_status == "outside_range":
                    ctx.score -= 10.0
                    ctx.reasons.append(
                        f"Version '{svc.version.strip()}' outside NVD affected range"
                    )
                else:
                    ctx.reasons.append(
                        f"Version '{svc.version.strip()}' unconfirmed against NVD CPE"
                    )

            # A service brand alone is too broad to recommend an exploit module
            # (for example, any PostgreSQL module for any PostgreSQL listener).
            # Keep candidates only when the target supplied a CVE or meaningful
            # service clue, multiple product-specific tokens align, or NVD
            # confirms the observed version is in the affected range.
            if (
                svc.family == ServiceFamily.DATABASE
                and not ctx.matched_cves
                and not specific_clue_hit
                and token_hit_count < 2
                and ctx.version_status != "affected"
            ):
                self._dbg_reject(ctx.module, "database identity alone is insufficient evidence")
                continue
            module_cves = set(self._extract_module_cves(ctx.module)) | {
                str(cve).upper()
                for cve in (mod_meta.get("cves") or [])
                if CVE_RE.fullmatch(str(cve))
            }
            if (
                module_cves
                and not (module_cves & set(ctx.matched_cves))
                and not specific_clue_hit
            ):
                self._dbg_reject(
                    ctx.module,
                    "known module CVEs are not supported by service-specific evidence",
                )
                continue

            # Canary
            if ctx.score > 0 and not (
                ctx.matched_cves or product_hit or clue_hit or family_hit or ctx.matched_cpes
            ):
                self._dbg_reject(
                    ctx.module,
                    f"SCORE CANARY score={ctx.score:.2f} without evidence",
                )
                continue

            if ctx.score < self.min_score:
                self._dbg_reject(ctx.module, f"score {ctx.score:.2f} < {self.min_score:.2f}")
                continue

            if module_type == "local":
                ctx.prerequisites.append("Local exploit: requires an existing session")
            if mod_meta.get("privileged") is True:
                ctx.prerequisites.append("Requires elevated privileges")
            session_types = sorted({
                str(v).strip().lower()
                for v in (mod_meta.get("session_types") or [])
                if str(v).strip()
            })
            if session_types:
                ctx.prerequisites.append("Required session type(s): " + ", ".join(session_types))

            self._dbg(
                f"ACCEPT {ctx.module} score={ctx.score:.2f} "
                f"cves={ctx.matched_cves} p={product_hit} c={clue_hit} f={family_hit}"
            )

            candidates.append(CandidateModule(
                module=ctx.module,
                target_ip=target.ip,
                port=svc.port,
                protocol=svc.protocol,
                score=round(ctx.score, 2),
                matched_cves=ctx.matched_cves,
                module_cves=sorted(set(
                    self._extract_module_cves(ctx.module)
                    + [
                        str(cve).upper()
                        for cve in (mod_meta.get("cves") or [])
                        if CVE_RE.fullmatch(str(cve))
                    ]
                )),
                matched_cpes=ctx.matched_cpes,
                matched_product=svc.product or svc.service_name,
                matched_version=ctx.version_matched,
                version_status=ctx.version_status,
                module_type=module_type or "unknown",
                module_scope=(
                    str(mod_meta.get("module_scope") or "")
                    or (module_type if module_type in {"remote", "local"} else "unknown")
                ),
                module_rank=str(mod_meta.get("rank") or "unknown"),
                target_names=list(mod_meta.get("targets") or []),
                default_target=mod_meta.get("default_target"),
                side_effects=list(mod_meta.get("side_effects") or []),
                stability=list(mod_meta.get("stability") or []),
                reliability=list(mod_meta.get("reliability") or []),
                supports_check=ctx.check_support == "supported",
                check_support=ctx.check_support,
                reasons=ctx.reasons,
                prerequisites=ctx.prerequisites,
            ))

        rank_order = {
            "excellent": 0,
            "great": 1,
            "good": 2,
            "normal": 3,
            "average": 4,
            "low": 5,
            "manual": 6,
        }
        candidates.sort(key=lambda c: (
            -c.score,
            rank_order.get(c.module_rank.lower(), 7),
            c.module,
        ))
        return candidates[: self.max_candidates_per_port]

    def match_targets(
        self,
        targets: Iterable[HostTarget],
        modules: Iterable[str],
        nvd_by_cve: dict[str, dict[str, Any]] | None = None,
        module_metadata: dict[str, dict[str, Any]] | None = None,
    ) -> list[CandidateModule]:
        all_candidates: list[CandidateModule] = []
        module_list = list(modules)
        for target in targets:
            for svc in target.ports.values():
                if svc.state == "open":
                    all_candidates.extend(
                        self.match_port(
                            target, svc, module_list,
                            nvd_by_cve=nvd_by_cve,
                            module_metadata=module_metadata,
                        )
                    )
        all_candidates.sort(key=lambda c: (-c.score, c.target_ip, c.port, c.module))
        return all_candidates
