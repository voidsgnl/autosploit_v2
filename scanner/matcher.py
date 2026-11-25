"""Strict candidate matching and scoring against refined service clues and NVD records."""

from __future__ import annotations

import re
from typing import Any, Iterable

from core.models import CandidateModule, HostTarget, PortService, ServiceFamily


CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
VERSION_TOKEN_RE = re.compile(r"v?\d+(?:\.\d+){1,3}", re.IGNORECASE)

STOPWORDS: frozenset[str] = frozenset({
    "server", "daemon", "service", "net", "http", "https", "www", "web", "unknown", "tcpwrapped",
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
})

# ── Platform OS -> blocked module path prefixes ───────────────────────────────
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
    ),
    "bsd": (
        "exploit/aix/",
        "exploit/android/",
        "exploit/apple_ios/",
        "exploit/linux/",
        "exploit/osx/",
        "exploit/solaris/",
        "exploit/windows/",
    ),
}

# ── Database sub-type discrimination ─────────────────────────────────────────
DATABASE_SUBTYPES: dict[str, tuple[str, ...]] = {
    "mysql":    ("mysql", "mariadb", "percona"),
    "postgres": ("postgres", "postgresql", "pgsql"),
    "redis":    ("redis",),
    "mongo":    ("mongo", "mongodb"),
    "mssql":    ("mssql", "sqlserver"),
    "oracle":   ("oracle", "tns"),
}

# ── Family -> module path tokens (broad service-family match) ─────────────────
FAMILY_PATH_TOKENS: dict[ServiceFamily, tuple[str, ...]] = {
    ServiceFamily.WEB: (
        "/http/", "/webapp/", "apache", "nginx", "iis", "tomcat", "jetty",
        "jenkins", "grafana", "gitlab", "wordpress", "drupal", "joomla",
        "phpmyadmin", "weblogic", "jboss", "glassfish", "coldfusion",
        "struts", "spring", "express", "gunicorn", "uvicorn", "werkzeug",
    ),
    ServiceFamily.SSH: (
        "/ssh/", "openssh", "libssh", "libssh2", "paramiko", "dropbear",
    ),
    ServiceFamily.SMB: (
        "/smb/", "samba", "smb", "netbios", "cifs", "ms08_067", "ms17_010",
        "eternalblue", "psexec",
    ),
    ServiceFamily.DATABASE: (
        "/mysql/", "/postgres/", "/redis/", "/mongo/", "/mssql/", "/oracle/",
        "/mariadb/", "/percona/", "sqlserver", "tns",
    ),
    ServiceFamily.FTP: (
        "/ftp/", "vsftpd", "proftpd", "pureftpd", "pure-ftpd", "wuftpd", "filezilla",
    ),
    ServiceFamily.MAIL: (
        "/smtp/", "/imap/", "/pop3/", "smtp", "imap", "pop3",
        "exim", "postfix", "dovecot", "sendmail", "roundcube", "squirrelmail", "zimbra",
    ),
    ServiceFamily.REMOTE_ACCESS: (
        "/rdp/", "/vnc/", "/telnet/", "/winrm/",
        "rdp", "vnc", "telnet", "winrm", "x11", "teamviewer", "anydesk",
    ),
    ServiceFamily.OTHER: (
        "/dns/", "/snmp/", "/ldap/",
        "bind", "dnsmasq", "unbound", "named",
        "snmp", "openldap", "elasticsearch", "rabbitmq", "kafka", "docker",
    ),
}

# ── Product-specific discriminating tokens ───────────────────────────────────
PRODUCT_EXCLUSIVE_TOKENS: frozenset[str] = frozenset({
    # Apache sub-projects (not httpd itself)
    "airflow", "continuum", "couchdb", "druid", "flink", "hadoop",
    "james", "superset", "apisix", "text4shell",
    "hbase", "hive", "hugegraph", "kafka", "karaf", "nifi", "ofbiz",
    "ranger", "solr", "spark", "struts", "zookeeper",
    # App servers / runtimes / frameworks
    "activemq", "coldfusion", "glassfish", "jboss", "jetty",
    "log4j", "spring", "weblogic", "websphere", "django", "flask", "laravel", "rails",
    "phusion", "passenger",
    # CMS / web apps / panels / DevOps
    "drupal", "joomla", "magento", "prestashop", "wordpress",
    "phpmyadmin", "roundcube", "squirrelmail", "webmin", "cockpit", "ajenti",
    "cpanel", "plesk", "bitbucket", "confluence", "gitlab", "grafana",
    "jenkins", "jira", "kibana", "sonarqube", "nexus", "artifactory",
    "argocd", "rancher", "kubernetes", "k8s", "traefik", "haproxy", "envoy",
    # Network / security / appliances / OT / IoT
    "citrix", "fortigate", "fortinet", "f5", "bigip", "sophos", "sonicwall",
    "checkpoint", "cisco", "junos", "netscaler", "paloalto", "pulse",
    "mikrotik", "ubiquiti", "unifi", "hikvision", "dahua", "ivanti",
    "zoho", "manageengine", "solarwinds",
    # Databases / search / caches / crypto
    "cassandra", "couchbase", "memcached", "redis",
    "elasticsearch", "opensearch", "yassl",
})

# ── Generic / ambiguous product identifiers ───────────────────────────────────
GENERIC_PRODUCT_PATTERNS: tuple[str, ...] = (
    "golang", "go ", "net/http",
    "lighttpd", "caddy", "httpd",
    "openssl",
    "unknown", "tcpwrapped",
)


def _normalize_architecture(raw: str) -> str:
    """Normalize common Nmap and Metasploit architecture labels."""
    value = (raw or "").strip().lower().replace("-", "_").replace(" ", "")
    aliases = {
        "amd64": "x64",
        "x86_64": "x64",
        "x86_64h": "x64",
        "i386": "x86",
        "i486": "x86",
        "i586": "x86",
        "i686": "x86",
        "i86pc": "x86",
        "armle": "arm",
        "armv5": "arm",
        "armv6": "arm",
        "armv7": "arm",
        "aarch64": "arm64",
        "armv8": "arm64",
        "ppc": "powerpc",
        "ppc64": "powerpc64",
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
    """Compare numeric versions while treating missing trailing components as zero."""
    width = max(len(left), len(right))
    lhs = left + (0,) * (width - len(left))
    rhs = right + (0,) * (width - len(right))
    return (lhs > rhs) - (lhs < rhs)


def _cpe23_identity(cpe: str) -> tuple[str, str, str] | None:
    """Return CPE part/vendor/product for 2.2 URI or 2.3 formatted identifiers."""
    parts = (cpe or "").strip().split(":")
    if len(parts) >= 6 and parts[0] == "cpe" and parts[1] == "2.3":
        part, vendor, product = (value.lower() for value in parts[2:5])
    elif len(parts) >= 5 and parts[0] == "cpe" and parts[1].startswith("/"):
        part, vendor, product = (parts[1][1:].lower(), parts[2].lower(), parts[3].lower())
    else:
        return None
    if not vendor or not product or vendor in ("*", "-") or product in ("*", "-"):
        return None
    return part, vendor, product


def _cpe_version(cpe: str) -> str:
    parts = (cpe or "").strip().split(":")
    if len(parts) >= 6 and parts[0:2] == ["cpe", "2.3"]:
        return parts[5]
    if len(parts) >= 5 and parts[0] == "cpe" and parts[1].startswith("/"):
        return parts[4]
    return ""


def _version_in_nvd_ranges(
    version_str: str,
    nvd_record: dict[str, Any],
    service_cpes: list[str] | None = None,
) -> bool:
    """Return True only when an NVD affected range matches this service CPE identity."""
    obs = _parse_version_tuple(version_str)
    if not obs:
        return False

    service_ids = {identity for identity in (
        _cpe23_identity(cpe) for cpe in (service_cpes or [])
    ) if identity}
    ranges = nvd_record.get("version_ranges") or []
    exact_cpes = nvd_record.get("cpes") or []

    # Exact-version CPE matches are direct evidence, but only for the same
    # vendor/product identity when service CPEs are available.
    for cpe in exact_cpes:
        identity = _cpe23_identity(str(cpe))
        if not identity:
            continue
        if not service_ids or identity not in service_ids:
            continue
        cpe_version = _parse_version_tuple(_cpe_version(str(cpe)))
        if cpe_version and _compare_versions(obs, cpe_version) == 0:
            return True

    for bounds in ranges:
        if not isinstance(bounds, dict):
            continue
        criteria = _cpe23_identity(str(bounds.get("criteria") or ""))
        if not criteria:
            continue
        if service_ids and criteria not in service_ids:
            continue
        if not service_ids:
            # Without a service CPE, do not infer a product match from a
            # version number alone.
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
    """Classify version evidence as affected, outside_range, or unknown."""
    obs = _parse_version_tuple(version_str)
    if not obs:
        return "unknown"
    service_ids = {identity for identity in (
        _cpe23_identity(cpe) for cpe in service_cpes
    ) if identity}
    if not service_ids:
        return "unknown"

    for record in nvd_records:
        for cpe in record.get("cpes") or []:
            identity = _cpe23_identity(str(cpe))
            if identity in service_ids:
                exact_version = _parse_version_tuple(_cpe_version(str(cpe)))
                if exact_version and obs == exact_version:
                    return "affected"

    has_applicable_range = False
    for record in nvd_records:
        for bounds in record.get("version_ranges") or []:
            if not isinstance(bounds, dict):
                continue
            if _cpe23_identity(str(bounds.get("criteria") or "")) not in service_ids:
                continue
            has_applicable_range = True
            if _version_in_nvd_ranges(version_str, {"version_ranges": [bounds]}, service_cpes):
                return "affected"
    return "outside_range" if has_applicable_range else "unknown"


def _detect_db_subtype(text: str) -> str:
    lower = (text or "").lower()
    for subtype, tokens in DATABASE_SUBTYPES.items():
        if any(tok in lower for tok in tokens):
            return subtype
    return ""


def _infer_host_os_key(target: HostTarget) -> str:
    os_text = f"{target.os_name} {' '.join(target.shodan_tags)}".lower()
    if any(k in os_text for k in ("freebsd", "openbsd", "netbsd", "dragonfly")):
        return "bsd"
    if any(
        k in os_text
        for k in (
            "linux", "ubuntu", "debian", "kali", "centos", "fedora",
            "arch", "rhel", "alpine",
        )
    ):
        return "linux"
    if "windows" in os_text:
        return "windows"
    if any(k in os_text for k in ("darwin", "mac os", "osx", "macos")):
        return "osx"
    return ""


def _infer_os_from_services(target: HostTarget) -> str:
    """Heuristic OS inference from service fingerprints and CPE strings."""
    for svc in target.ports.values():
        for cpe in svc.cpe:
            cpe_l = cpe.lower()
            if any(token in cpe_l for token in (":o:freebsd:", ":o:openbsd:", ":o:netbsd:", ":o:dragonfly:")):
                return "bsd"
            if ":o:linux:" in cpe_l or ":o:canonical:" in cpe_l or ":o:debian:" in cpe_l:
                return "linux"
            if ":o:microsoft:windows" in cpe_l:
                return "windows"
            if ":o:apple:mac_os" in cpe_l or ":o:apple:macos" in cpe_l:
                return "osx"

    bsd_signals = ("freebsd", "openbsd", "netbsd", "dragonfly")
    linux_signals = (
        "dropbear", "openssh", "ubuntu", "debian", "centos", "fedora",
        "rhel", "alpine", "arch", "kali", "linux", "unix",
        "synology", "qnap", "vsftpd", "proftpd", "postfix", "exim",
        "dovecot", "apache/", "apache httpd", "nginx/", "mysql",
        "postgresql", "ssh",
    )
    windows_signals = (
        "microsoft", "iis", "windows", "ms sql", "mssql", "sql server",
        "exchange", "outlook web", "sharepoint", "winrm",
        "active directory", "ms-wbt-server", "openssh for windows",
    )
    macos_signals = ("darwin", "macos", "apple")

    all_text = " ".join(
        f"{svc.product} {svc.version} {svc.service_name} {svc.extrainfo}"
        for svc in target.ports.values()
    ).lower()

    bsd_hits = sum(1 for s in bsd_signals if s in all_text)
    linux_hits = sum(1 for s in linux_signals if s in all_text)
    windows_hits = sum(1 for s in windows_signals if s in all_text)
    macos_hits = sum(1 for s in macos_signals if s in all_text)

    # BSD fingerprints often include OpenSSH/SSH, which are also counted as
    # generic Linux signals. An explicit BSD product/OS marker takes priority.
    if bsd_hits:
        return "bsd"
    if linux_hits > windows_hits and linux_hits > macos_hits:
        return "linux"
    if windows_hits > linux_hits and windows_hits > macos_hits:
        return "windows"
    if macos_hits > linux_hits and macos_hits > windows_hits:
        return "osx"
    return ""


def _is_generic_product(product_norm: str) -> bool:
    """True when the product string is too vague to discriminate between modules."""
    return any(pat in product_norm for pat in GENERIC_PRODUCT_PATTERNS)


def _token_in_mod(token: str, mod_lower: str) -> bool:
    """True when token appears as a complete path/word segment in mod_lower."""
    if not token or token not in mod_lower:
        return False
    if "/" in token:
        return token in mod_lower
    return token in re.split(r"[/_-]", mod_lower)


def _multi_token_hit(match_tokens: set[str], mod_lower: str) -> int:
    """Count how many tokens appear as complete segments in the module path."""
    return sum(1 for tok in match_tokens if _token_in_mod(tok, mod_lower))


def _extract_clue_tokens(target: HostTarget, svc: PortService) -> set[str]:
    """Extract normalized tokens from port/host clues and NSE script outputs."""
    tokens: set[str] = set()
    # Only port-level clues are safe for this service. Host-level clues are
    # excluded to prevent evidence from one service contaminating another.
    for clue in svc.clues:
        if clue.kind not in CLUE_TOKEN_KINDS or not clue.value:
            continue
        for tok in re.split(r"[^a-z0-9]+", str(clue.value).lower()):
            if len(tok) >= 3 and tok not in STOPWORDS:
                tokens.add(tok)

    for script_id, output in (svc.nse_scripts or {}).items():
        if script_id in CLUE_NSE_SCRIPTS and output:
            for tok in re.split(r"[^a-z0-9]+", output.lower()):
                if len(tok) >= 3 and tok not in STOPWORDS:
                    tokens.add(tok)

    return tokens


def _is_non_web_http_module(svc: PortService, mod_lower: str) -> bool:
    """True if module targets HTTP/HTTPS while service is explicitly non-HTTP."""
    if svc.family == ServiceFamily.WEB:
        return False
    if svc.service_name.lower() in ("http", "https", "http-alt", "https-alt"):
        return False
    return "/http/" in mod_lower or "/webapp/" in mod_lower


class StrictCandidateMatcher:
    """Matches service clues and NVD data to Metasploit modules without noisy cross-product matches."""

    def __init__(self, max_candidates_per_port: int = 5) -> None:
        self.max_candidates_per_port = max(1, int(max_candidates_per_port))

    @staticmethod
    def _extract_module_cves(module_path: str) -> list[str]:
        return list(dict.fromkeys(m.group(0).upper() for m in CVE_RE.finditer(module_path or "")))

    @staticmethod
    def _cpe_product_tokens(cpe_list: list[str]) -> set[str]:
        tokens: set[str] = set()
        for cpe in cpe_list:
            parts = cpe.split(":")
            if len(parts) >= 5:
                for idx in (3, 4):
                    val = parts[idx].strip().lower()
                    if val and val not in ("*", "-"):
                        tokens.add(val)
        return tokens

    def match_port(
        self,
        target: HostTarget,
        svc: PortService,
        modules: Iterable[str],
        nvd_by_cve: dict[str, dict[str, Any]] | None = None,
        module_metadata: dict[str, dict[str, Any]] | None = None,
    ) -> list[CandidateModule]:
        """Score and rank candidate modules for one open PortService."""
        if svc.state != "open":
            return []

        nvd_map = nvd_by_cve or {}
        metadata_map = module_metadata or {}
        # Host-wide CVEs are not assigned to every port. Only use CVEs
        # explicitly associated with this service.
        svc_cves = set(
            [c.upper() for c in svc.nse_cves]
            + [cl.value.upper() for cl in svc.clues if cl.kind == "cve"]
        )
        product_raw = (svc.product or "").strip()
        service_raw = (svc.service_name or "").strip()
        product_norm = (product_raw or service_raw).lower()

        has_specific_identity = bool(
            product_raw or (service_raw and service_raw.lower() not in ("unknown", "tcpwrapped"))
        )
        is_generic = _is_generic_product(product_norm)

        product_tokens: set[str] = {
            tok
            for tok in re.split(r"[^a-z0-9]+", product_norm)
            if len(tok) >= 3 and tok not in STOPWORDS
        }
        clue_tokens = _extract_clue_tokens(target, svc)
        cpe_tokens = self._cpe_product_tokens(svc.cpe)
        family_tokens = FAMILY_PATH_TOKENS.get(svc.family, ())

        os_key = _infer_host_os_key(target) or _infer_os_from_services(target)
        blocked_prefixes = (
            PLATFORM_PREFIX_BLOCKLIST.get("", ())
            + PLATFORM_PREFIX_BLOCKLIST.get(os_key, ())
        )

        svc_db_subtype = (
            _detect_db_subtype(f"{service_raw} {product_raw}")
            if svc.family == ServiceFamily.DATABASE
            else ""
        )
        subtype_tokens = set(DATABASE_SUBTYPES.get(svc_db_subtype, ())) if svc_db_subtype else set()
        match_tokens = product_tokens | subtype_tokens
        all_tokens = match_tokens | clue_tokens

        identity_blob = f"{product_norm} {' '.join(sorted(clue_tokens))}"
        svc_exclusive_tokens = {t for t in PRODUCT_EXCLUSIVE_TOKENS if t in identity_blob}

        candidates: list[CandidateModule] = []

        for raw_mod in modules:
            mod = str(raw_mod or "").strip()
            if not mod:
                continue
            mod_lower = mod.lower()
            mod_meta = metadata_map.get(mod, {})
            mod_cves = sorted(set(self._extract_module_cves(mod)) | {
                str(cve).upper() for cve in mod_meta.get("cves", [])
                if CVE_RE.fullmatch(str(cve))
            })

            # Explicit source metadata can rule out a platform mismatch. Unknown
            # or dynamic platform declarations are deliberately not treated as proof.
            declared_platforms = {str(p).lower() for p in mod_meta.get("platforms", [])}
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
            compatible = known_platforms.get(os_key, set())
            if compatible and recognized and not (declared_platforms & compatible):
                continue

            # Architecture is enforced only when Nmap supplied a high-confidence
            # OS-class architecture and the module has a static Arch declaration.
            # Missing/dynamic declarations and weak host evidence remain unknown.
            declared_arches = {
                _normalize_architecture(str(arch))
                for arch in mod_meta.get("architectures", [])
                if str(arch).strip()
            }
            host_arch = (
                _normalize_architecture(target.architecture)
                if target.architecture and target.architecture_accuracy >= 80
                else ""
            )
            if host_arch and declared_arches and host_arch not in declared_arches:
                continue

            # 1. Platform OS hard-block
            if blocked_prefixes and any(mod_lower.startswith(p) for p in blocked_prefixes):
                continue

            # 2. Product-exclusive token check (re-allowed only if a CVE matches)
            mod_exclusive = {t for t in PRODUCT_EXCLUSIVE_TOKENS if t in mod_lower}
            exclusive_mismatch = bool(mod_exclusive and not (mod_exclusive & svc_exclusive_tokens))

            # 3. CVE matching
            matched_cves = sorted(cve for cve in mod_cves if cve in svc_cves)
            for cve in svc_cves:
                if cve in matched_cves:
                    continue
                nvd_rec = nvd_map.get(cve)
                if not nvd_rec:
                    continue
                desc_lower = str(nvd_rec.get("description") or "").lower()
                nvd_cpe_tokens = self._cpe_product_tokens(nvd_rec.get("cpes") or [])
                svc_product_matches_cve = (all_tokens and (all_tokens & nvd_cpe_tokens)) or (
                    len(product_norm) >= 4 and product_norm in desc_lower
                )
                # Family-level similarity cannot associate a CVE with a module.
                mod_references_cve_product = bool(
                    nvd_cpe_tokens
                    and any(_token_in_mod(tok, mod_lower) for tok in nvd_cpe_tokens)
                )
                if svc_product_matches_cve and mod_references_cve_product:
                    matched_cves.append(cve)

            if exclusive_mismatch and not matched_cves:
                continue

            if _is_non_web_http_module(svc, mod_lower) and not matched_cves:
                continue

            # 4. Database sub-type gate
            if svc.family == ServiceFamily.DATABASE and svc_db_subtype and not matched_cves:
                mod_db_subtype = _detect_db_subtype(mod_lower)
                if mod_db_subtype != svc_db_subtype:
                    continue

            # 5. Product, clue, and family hit signals
            token_hit_count = _multi_token_hit(match_tokens, mod_lower)
            clue_hit_count = _multi_token_hit(clue_tokens, mod_lower)
            product_hit = bool(token_hit_count > 0 or (match_tokens & cpe_tokens))
            clue_hit = bool(clue_hit_count > 0 or (clue_tokens & cpe_tokens))
            family_hit = bool(family_tokens and any(_token_in_mod(tok, mod_lower) for tok in family_tokens))

            # 6. Identity gate
            if has_specific_identity:
                if not matched_cves and not product_hit and not clue_hit:
                    continue
                if is_generic and not matched_cves and not clue_hit and token_hit_count < 2:
                    continue
            elif not matched_cves and not product_hit and not clue_hit:
                continue

            # 7. Scoring
            score = 0.0
            reasons: list[str] = []
            matched_cpes: list[str] = []

            if matched_cves:
                score += 40.0 * len(matched_cves)
                reasons.append(f"CVE match: {', '.join(matched_cves)}")

            if product_hit:
                extra = max(0, token_hit_count - 1) * 5.0
                score += 30.0 + extra
                reasons.append(
                    f"Product/CPE aligned with '{svc.product or svc.service_name}' "
                    f"({token_hit_count} token(s))"
                )
            elif clue_hit:
                extra = min(max(clue_hit_count - 1, 0) * 5.0, 10.0)
                score += 20.0 + extra
                reasons.append(f"Clue/NSE aligned ({clue_hit_count} token(s))")
            elif family_hit:
                score += 20.0
                reasons.append(f"Service family '{svc.family.value}' aligned")

            for cpe in svc.cpe:
                cpe_lower = cpe.lower()
                for tok in all_tokens | cpe_tokens:
                    if tok and tok in cpe_lower and cpe not in matched_cpes:
                        matched_cpes.append(cpe)
            if matched_cpes:
                score += 10.0
                reasons.append(f"CPE evidence: {matched_cpes[0]}")

            version_matched = ""
            version_status = "unknown"
            if svc.version and matched_cves:
                relevant_records = [
                    nvd_map[cve] for cve in matched_cves if cve in nvd_map
                ]
                version_status = _version_range_status(
                    svc.version,
                    relevant_records,
                    svc.cpe,
                )
                if version_status == "affected":
                    score += 25.0
                    version_matched = svc.version.strip()
                    reasons.append(
                        f"Version '{svc.version.strip()}' confirmed by matching NVD CPE affected range"
                    )
                elif version_status == "outside_range":
                    score -= 10.0
                    reasons.append(
                        f"Version '{svc.version.strip()}' is outside the published NVD affected range"
                    )
                else:
                    reasons.append(
                        f"Version '{svc.version.strip()}' could not be confirmed against a matching NVD CPE"
                    )

            if score < 20.0:
                continue

            prerequisites: list[str] = []
            module_type = str(mod_meta.get("module_type") or "").lower()
            check_support = str(mod_meta.get("check_support") or "unknown").lower()
            if check_support not in {"supported", "unsupported", "unknown"}:
                check_support = "unknown"
            if module_type == "local":
                prerequisites.append("Local exploit: requires an existing session")
            if mod_meta.get("privileged") is True:
                prerequisites.append("Requires elevated privileges")
            session_types = sorted({
                str(value).strip().lower()
                for value in mod_meta.get("session_types", [])
                if str(value).strip()
            })
            if session_types:
                prerequisites.append(
                    "Required session type(s): " + ", ".join(session_types)
                )

            candidates.append(
                CandidateModule(
                    module=mod,
                    target_ip=target.ip,
                    port=svc.port,
                    protocol=svc.protocol,
                    score=round(score, 2),
                    matched_cves=matched_cves,
                    matched_cpes=matched_cpes,
                    matched_product=svc.product or svc.service_name,
                    matched_version=version_matched,
                    version_status=version_status,
                    module_type=module_type or "unknown",
                    supports_check=check_support == "supported",
                    check_support=check_support,
                    reasons=reasons,
                    prerequisites=prerequisites,
                )
            )

        candidates.sort(key=lambda c: (-c.score, c.module))
        strict = candidates[: self.max_candidates_per_port]
        # Family labels categorize services; they are not evidence of a
        # module being compatible with a specific product or vulnerability.
        return strict

    def match_targets(
        self,
        targets: Iterable[HostTarget],
        modules: Iterable[str],
        nvd_by_cve: dict[str, dict[str, Any]] | None = None,
        module_metadata: dict[str, dict[str, Any]] | None = None,
    ) -> list[CandidateModule]:
        """Rank candidates across all hosts and open ports."""
        all_candidates: list[CandidateModule] = []
        module_list = list(modules)
        for target in targets:
            for svc in target.ports.values():
                if svc.state == "open":
                    all_candidates.extend(
                        self.match_port(
                            target,
                            svc,
                            module_list,
                            nvd_by_cve=nvd_by_cve,
                            module_metadata=module_metadata,
                        )
                    )
        all_candidates.sort(key=lambda c: (-c.score, c.target_ip, c.port, c.module))
        return all_candidates