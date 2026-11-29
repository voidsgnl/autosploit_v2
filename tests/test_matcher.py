"""Unit tests for StrictCandidateMatcher scoring, NVD range checks, and filtering."""

from __future__ import annotations

import unittest

from core.models import Clue, HostTarget, ServiceFamily
from scanner.matcher import StrictCandidateMatcher, assess_cve_applicability


class MatcherTests(unittest.TestCase):
    def setUp(self) -> None:
        self.matcher = StrictCandidateMatcher(max_candidates_per_port=5)

    def test_matches_cve_and_nvd_version_range(self) -> None:
        target = HostTarget(ip="192.168.1.50")
        svc = target.get_or_create_port(80, "tcp")
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.version = "2.4.49"
        svc.cpe = ["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"]
        svc.family = ServiceFamily.WEB
        svc.nse_cves = ["CVE-2021-41773"]

        modules = [
            "exploit/multi/http/apache_normalize_path_rce",
            "exploit/windows/smb/ms17_010_eternalblue",
        ]
        nvd_by_cve = {
            "CVE-2021-41773": {
                "cve_id": "CVE-2021-41773",
                "description": "Path traversal in Apache HTTP Server 2.4.49.",
                "cpes": ["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"],
                "version_ranges": [
                    {
                        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                        "versionStartIncluding": "2.4.49",
                        "versionEndIncluding": "2.4.49",
                    }
                ],
            }
        }

        ranked = self.matcher.match_port(
            target,
            svc,
            modules,
            nvd_by_cve=nvd_by_cve,
            module_metadata={
                modules[0]: {"cves": ["CVE-2021-41773"]},
            },
        )
        self.assertEqual([c.module for c in ranked], ["exploit/multi/http/apache_normalize_path_rce"])
        self.assertIn("CVE-2021-41773", ranked[0].matched_cves)
        self.assertGreaterEqual(ranked[0].score, 65.0)
        self.assertEqual(ranked[0].version_status, "affected")
        self.assertEqual(ranked[0].matched_version, "2.4.49")
        self.assertTrue(any("CVE-2021-41773" in reason for reason in ranked[0].reasons))

    def test_applicability_requires_exact_product_identity_and_in_range_version(self) -> None:
        target = HostTarget(ip="192.0.2.90")
        svc = target.get_or_create_port(443)
        svc.product = "Apache httpd"
        svc.version = "2.4.49"
        svc.cpe = ["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"]
        record = {
            "cpes": ["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
            "version_ranges": [{
                "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                "versionEndIncluding": "2.4.49",
            }],
        }
        result = assess_cve_applicability(svc, record)
        self.assertEqual(result["status"], "potentially_applicable")
        self.assertEqual(result["identity"], "exact")

        svc.cpe = ["cpe:2.3:a:nginx:nginx:2.4.49:*:*:*:*:*:*:*"]
        result = assess_cve_applicability(svc, record)
        self.assertEqual(result["status"], "product_mismatch")

    def test_module_does_not_inherit_same_vendor_unrelated_cves(self) -> None:
        target = HostTarget(ip="192.0.2.91")
        svc = target.get_or_create_port(80)
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.version = "2.4.49"
        svc.cpe = ["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"]
        svc.family = ServiceFamily.WEB
        svc.nse_cves = ["CVE-2021-41773", "CVE-2024-11111"]
        nvd = {
            "CVE-2021-41773": {
                "description": "Path traversal in Apache HTTP Server.",
                "cpes": ["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
                "version_ranges": [{
                    "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "2.4.49",
                    "versionEndIncluding": "2.4.49",
                }],
            },
            "CVE-2024-11111": {
                "description": "Authentication bypass in Apache HTTP Server.",
                "cpes": ["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
                "version_ranges": [{
                    "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "2.4.49",
                    "versionEndIncluding": "2.4.49",
                }],
            },
        }
        ranked = self.matcher.match_port(
            target,
            svc,
            ["exploit/multi/http/apache_normalize_path_rce"],
            nvd_by_cve=nvd,
            module_metadata={
                "exploit/multi/http/apache_normalize_path_rce": {
                    "cves": ["CVE-2021-41773"],
                },
            },
        )
        self.assertEqual(len(ranked), 1)
        self.assertEqual(ranked[0].matched_cves, ["CVE-2021-41773"])

    def test_service_cve_does_not_match_unrelated_apache_exploit_modules(self) -> None:
        target = HostTarget(ip="192.0.2.93")
        svc = target.get_or_create_port(80)
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.version = "2.4.41"
        svc.cpe = ["cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*"]
        svc.family = ServiceFamily.WEB
        svc.add_clue(Clue(
            source="nvd_cpe",
            kind="cve",
            value="CVE-2020-11984",
        ))
        nvd = {
            "CVE-2020-11984": {
                "description": "Apache HTTP Server 2.4.32 to 2.4.44 mod_proxy_uwsgi issue.",
                "cpes": ["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
                "version_ranges": [{
                    "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "2.4.32",
                    "versionEndIncluding": "2.4.44",
                }],
            },
        }
        modules = [
            "exploit/multi/http/apache_mod_cgi_bash_env_exec",
            "exploit/multi/http/apache_normalize_path_rce",
            "exploit/linux/persistence/apache_htaccess",
        ]
        metadata = {
            modules[0]: {"cves": ["CVE-2014-6271", "CVE-2014-6278"]},
            modules[1]: {"cves": ["CVE-2021-41773", "CVE-2021-42013"]},
            modules[2]: {"module_type": "local", "cves": []},
        }

        self.assertEqual(
            self.matcher.match_port(
                target, svc, modules, nvd_by_cve=nvd, module_metadata=metadata,
            ),
            [],
        )

    def test_nvd_cpe_cve_outside_observed_range_is_not_a_module_cve_match(self) -> None:
        target = HostTarget(ip="192.0.2.92")
        svc = target.get_or_create_port(80)
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.version = "2.4.49"
        svc.cpe = ["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"]
        svc.family = ServiceFamily.WEB
        svc.add_clue(Clue(
            source="nvd_cpe",
            kind="cve",
            value="CVE-2024-11111",
        ))
        nvd = {
            "CVE-2024-11111": {
                "description": "Path traversal in Apache HTTP Server.",
                "cpes": ["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
                "version_ranges": [{
                    "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "2.4.50",
                }],
            }
        }
        ranked = self.matcher.match_port(
            target,
            svc,
            ["exploit/multi/http/apache_cve_2024_11111_path_traversal"],
            nvd_by_cve=nvd,
        )
        self.assertTrue(ranked)
        self.assertEqual(ranked[0].matched_cves, [])

    def test_version_outside_matching_nvd_range_is_not_marked_affected(self) -> None:
        target = HostTarget(ip="192.0.2.31")
        svc = target.get_or_create_port(80)
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.version = "2.4.49"
        svc.cpe = ["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"]
        svc.family = ServiceFamily.WEB
        svc.nse_cves = ["CVE-2024-12345"]
        nvd = {
            "CVE-2024-12345": {
                "cpes": ["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
                "version_ranges": [{
                    "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "2.4.50",
                }],
            }
        }
        module = "exploit/multi/http/apache_generic"
        ranked = self.matcher.match_port(
            target,
            svc,
            [module],
            nvd_by_cve=nvd,
            module_metadata={module: {"cves": ["CVE-2024-12345"]}},
        )
        self.assertEqual(len(ranked), 1)
        self.assertEqual(ranked[0].version_status, "outside_range")
        self.assertEqual(ranked[0].matched_version, "")

    def test_version_range_requires_matching_service_cpe_identity(self) -> None:
        target = HostTarget(ip="192.0.2.32")
        svc = target.get_or_create_port(80)
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.version = "2.4.49"
        svc.cpe = ["cpe:2.3:a:nginx:nginx:2.4.49:*:*:*:*:*:*:*"]
        svc.family = ServiceFamily.WEB
        svc.nse_cves = ["CVE-2024-12345"]
        nvd = {
            "CVE-2024-12345": {
                "cpes": ["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
                "version_ranges": [{
                    "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "2.4.0",
                }],
            }
        }
        module = "exploit/multi/http/apache_generic"
        ranked = self.matcher.match_port(
            target,
            svc,
            [module],
            nvd_by_cve=nvd,
            module_metadata={module: {"cves": ["CVE-2024-12345"]}},
        )
        self.assertEqual(len(ranked), 1)
        self.assertEqual(ranked[0].version_status, "unknown")
        self.assertEqual(ranked[0].matched_version, "")

    def test_vendor_patched_version_string_remains_unconfirmed(self) -> None:
        target = HostTarget(ip="192.0.2.35")
        svc = target.get_or_create_port(80)
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.version = "2.4.49-ubuntu1"
        svc.cpe = ["cpe:/a:apache:http_server:2.4.49"]
        svc.family = ServiceFamily.WEB
        svc.nse_cves = ["CVE-2024-12345"]
        nvd = {
            "CVE-2024-12345": {
                "cpes": ["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
                "version_ranges": [{
                    "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "2.4.49",
                    "versionEndIncluding": "2.4.49",
                }],
            }
        }
        module = "exploit/multi/http/apache_generic"
        ranked = self.matcher.match_port(
            target,
            svc,
            [module],
            nvd_by_cve=nvd,
            module_metadata={module: {"cves": ["CVE-2024-12345"]}},
        )
        self.assertEqual(len(ranked), 1)
        self.assertEqual(ranked[0].version_status, "unknown")
        self.assertEqual(ranked[0].matched_version, "")

    def test_cpe22_service_identity_matches_nvd_cpe23_range(self) -> None:
        target = HostTarget(ip="192.0.2.34")
        svc = target.get_or_create_port(80)
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.version = "2.4.49"
        svc.cpe = ["cpe:/a:apache:http_server:2.4.49"]
        svc.family = ServiceFamily.WEB
        svc.nse_cves = ["CVE-2024-12345"]
        nvd = {
            "CVE-2024-12345": {
                "cpes": ["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
                "version_ranges": [{
                    "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "2.4.49",
                    "versionEndIncluding": "2.4.49",
                }],
            }
        }
        module = "exploit/multi/http/apache_generic"
        ranked = self.matcher.match_port(
            target,
            svc,
            [module],
            nvd_by_cve=nvd,
            module_metadata={module: {"cves": ["CVE-2024-12345"]}},
        )
        self.assertEqual(len(ranked), 1)
        self.assertEqual(ranked[0].version_status, "affected")

    def test_module_path_version_is_not_version_compatibility_evidence(self) -> None:
        target = HostTarget(ip="192.0.2.33")
        svc = target.get_or_create_port(80)
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.version = "2.4.49"
        svc.family = ServiceFamily.WEB
        svc.nse_cves = ["CVE-2024-12345"]
        ranked = self.matcher.match_port(
            target,
            svc,
            ["exploit/multi/http/apache_2_4_49_generic"],
        )
        self.assertEqual(len(ranked), 1)
        self.assertEqual(ranked[0].version_status, "unknown")
        self.assertEqual(ranked[0].matched_version, "")

    def test_filters_out_completely_unrelated_modules(self) -> None:
        target = HostTarget(ip="192.168.1.51")
        svc = target.get_or_create_port(22, "tcp")
        svc.service_name = "ssh"
        svc.product = "OpenSSH"
        svc.version = "8.9p1"
        svc.family = ServiceFamily.SSH

        modules = ["exploit/windows/smb/ms17_010_eternalblue"]
        ranked = self.matcher.match_port(target, svc, modules)
        self.assertEqual(ranked, [])

    def test_cve_match_does_not_override_service_platform_or_product_guards(self) -> None:
        target = HostTarget(ip="192.0.2.93", os_name="Windows Server 2022", os_accuracy=95)
        smb = target.get_or_create_port(445)
        smb.service_name = "microsoft-ds"
        smb.product = "Samba"
        smb.family = ServiceFamily.SMB
        smb.nse_cves = ["CVE-2017-0144"]
        cve_metadata = {"cves": ["CVE-2017-0144"]}

        self.assertEqual(
            self.matcher.match_port(
                target,
                smb,
                ["exploit/multi/http/apache_generic_issue"],
                module_metadata={
                    "exploit/multi/http/apache_generic_issue": cve_metadata,
                },
            ),
            [],
        )
        self.assertEqual(
            self.matcher.match_port(
                target,
                smb,
                ["exploit/linux/smb/ms17_010_eternalblue"],
                module_metadata={
                    "exploit/linux/smb/ms17_010_eternalblue": cve_metadata,
                },
            ),
            [],
        )

        inferred_target = HostTarget(ip="192.0.2.94")
        iis = inferred_target.get_or_create_port(80)
        iis.service_name = "http"
        iis.product = "Windows Server IIS"
        iis.family = ServiceFamily.WEB
        ssh = inferred_target.get_or_create_port(22)
        ssh.service_name = "ssh"
        ssh.product = "OpenSSH"
        ssh.family = ServiceFamily.SSH
        ssh_module = "exploit/linux/ssh/openssh_userauth"
        self.assertEqual(
            self.matcher.match_port(inferred_target, ssh, [ssh_module]),
            [],
        )

        ssh_target = HostTarget(ip="192.0.2.95", os_name="Linux", os_accuracy=95)
        ssh = ssh_target.get_or_create_port(22)
        ssh.service_name = "ssh"
        ssh.product = "OpenSSH"
        ssh.family = ServiceFamily.SSH
        ssh.nse_cves = ["CVE-2024-12345"]
        noisy_module = "exploit/multi/ssh/firefox_ssh_auth"
        self.assertEqual(
            self.matcher.match_port(
                ssh_target,
                ssh,
                [noisy_module],
                module_metadata={noisy_module: {"cves": ["CVE-2024-12345"]}},
            ),
            [],
        )

        web = target.get_or_create_port(80)
        web.service_name = "http"
        web.product = "Apache httpd"
        web.family = ServiceFamily.WEB
        web.nse_cves = ["CVE-2024-12345"]
        wordpress_module = "exploit/multi/http/wordpress_plugin_upload"
        self.assertEqual(
            self.matcher.match_port(
                target,
                web,
                [wordpress_module],
                module_metadata={wordpress_module: {"cves": ["CVE-2024-12345"]}},
            ),
            [],
        )

    def test_generic_get_token_does_not_match_unrelated_web_exploits(self) -> None:
        target = HostTarget(ip="192.0.2.80")
        svc = target.get_or_create_port(80, "tcp")
        svc.service_name = "http"
        svc.product = "Apache httpd 2.4.41"
        svc.family = ServiceFamily.WEB
        svc.add_clue(Clue(source="nmap", kind="http_title", value="GET /index.html"))

        ranked = self.matcher.match_port(target, svc, [
            "exploit/linux/http/epmp1000_get_chart_cmd_shell",
            "exploit/multi/http/get_simple_cms_upload_exec",
        ])
        self.assertEqual(ranked, [])

    def test_generic_ssh_protocol_token_does_not_match_unrelated_ssh_exploits(self) -> None:
        target = HostTarget(ip="192.0.2.81")
        svc = target.get_or_create_port(22, "tcp")
        svc.service_name = "ssh"
        svc.product = "OpenSSH"
        svc.version = "8.2p1"
        svc.family = ServiceFamily.SSH
        svc.add_clue(Clue(source="nmap", kind="banner", value="SSH-2.0-OpenSSH_8.2p1"))

        ranked = self.matcher.match_port(target, svc, [
            "exploit/linux/ssh/ceragon_ssh_auth_bypass",
            "exploit/linux/ssh/exagrid_ssh_rce",
        ])
        self.assertEqual(ranked, [])

    def test_service_cpe_is_not_credited_to_unrelated_modules(self) -> None:
        target = HostTarget(ip="127.0.0.1")
        svc = target.get_or_create_port(80, "tcp")
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.version = "2.4.66"
        svc.cpe = ["cpe:/a:apache:http_server:2.4.66"]
        svc.family = ServiceFamily.WEB
        unrelated = [
            "exploit/irix/lpd/tagprinter_exec",
            "exploit/linux/fileformat/unrar_cve_2022_30333",
            "exploit/linux/http/accellion_fta_getstatus_oauth",
            "exploit/multi/http/apache_rocketmq_update_config",
            "exploit/multi/http/apache_roller_ognl_injection",
            "exploit/multi/http/apache_jetspeed_file_upload",
        ]

        self.assertEqual(self.matcher.match_port(target, svc, unrelated), [])

        matched = self.matcher.match_port(
            target,
            svc,
            ["exploit/multi/http/apache_normalize_path_rce"],
            module_metadata={
                "exploit/multi/http/apache_normalize_path_rce": {
                    "cves": ["CVE-2021-41773"],
                },
            },
        )
        self.assertEqual(matched, [])

    def test_clue_match_reports_the_specific_tokens_that_matched(self) -> None:
        target = HostTarget(ip="127.0.0.1")
        svc = target.get_or_create_port(80, "tcp")
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.family = ServiceFamily.WEB
        svc.add_clue(Clue(
            source="nmap", kind="http_title", value="Struts2 Content-Type demo",
        ))

        ranked = self.matcher.match_port(
            target, svc, ["exploit/multi/http/struts2_content_type_ognl"]
        )
        self.assertEqual(len(ranked), 1)
        self.assertTrue(any(
            "Clue/NSE tokens aligned:" in reason and "struts2" in reason
            for reason in ranked[0].reasons
        ))

    def test_service_cpe_does_not_create_clue_hits_for_other_products(self) -> None:
        target = HostTarget(ip="127.0.0.1")
        svc = target.get_or_create_port(8081, "tcp")
        svc.service_name = "http"
        svc.product = "Golang net/http server"
        svc.cpe = ["cpe:/a:golang:go"]
        svc.family = ServiceFamily.WEB

        self.assertEqual(
            self.matcher.match_port(
                target, svc, ["exploit/multi/http/struts2_content_type_ognl"]
            ),
            [],
        )

    def test_web_runtime_cpe_does_not_match_unrelated_php_app_exploits(self) -> None:
        target = HostTarget(ip="127.0.0.1")
        svc = target.get_or_create_port(8080, "tcp")
        svc.service_name = "http"
        svc.extrainfo = "PHP 8.5.4"
        svc.cpe = ["cpe:/a:php:php:8.5.4"]
        svc.family = ServiceFamily.WEB
        modules = [
            "exploit/linux/http/dlink_command_php_exec_noauth",
            "exploit/linux/http/glpi_htmlawed_php_injection",
            "exploit/linux/http/ispconfig_lang_edit_php_code_injection",
            "exploit/linux/http/pivotx_index_php_overwrite",
            "exploit/multi/http/caidao_php_backdoor_exec",
        ]

        self.assertEqual(self.matcher.match_port(target, svc, modules), [])

    def test_generic_web_clue_words_do_not_match_application_modules(self) -> None:
        target = HostTarget(ip="127.0.0.1")
        svc = target.get_or_create_port(4280, "tcp")
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.version = "2.4.25"
        svc.family = ServiceFamily.WEB
        svc.add_clue(Clue(
            source="nmap", kind="http_header",
            value="PHPSESSID path=/; Cache-Control: no-cache, must-revalidate; Connection: close",
        ))

        self.assertEqual(
            self.matcher.match_port(
                target,
                svc,
                [
                    "exploit/multi/php/jorani_path_trav",
                    "exploit/multi/php/php_unserialize_zval_cookie",
                    "exploit/linux/http/control_web_panel_api_cmd_exec",
                    "exploit/multi/browser/java_rmi_connection_impl",
                    "exploit/unix/webapp/cakephp_cache_corruption",
                    "exploit/unix/webapp/mambo_cache_lite",
                ],
            ),
            [],
        )

    def test_known_module_cves_do_not_match_wrong_apache_version_by_name_alone(self) -> None:
        target = HostTarget(ip="127.0.0.1")
        svc = target.get_or_create_port(4280, "tcp")
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.version = "2.4.25"
        svc.cpe = ["cpe:/a:apache:http_server:2.4.25"]
        svc.family = ServiceFamily.WEB
        svc.add_clue(Clue(
            source="nmap_nse", kind="http_header",
            value="Server: Apache/2.4.25 (Debian)",
        ))
        modules = [
            "exploit/multi/http/apache_mod_cgi_bash_env_exec",
            "exploit/multi/http/apache_normalize_path_rce",
        ]
        metadata = {
            modules[0]: {"cves": ["CVE-2014-6271", "CVE-2014-6278"]},
            modules[1]: {"cves": ["CVE-2021-41773", "CVE-2021-42013"]},
        }

        self.assertEqual(
            self.matcher.match_port(target, svc, modules, module_metadata=metadata),
            [],
        )

    def test_database_subtype_and_linux_platform_isolation(self) -> None:
        target = HostTarget(ip="127.0.0.1", os_name="Linux", os_accuracy=95)
        pg_svc = target.get_or_create_port(5432, "tcp")
        pg_svc.service_name = "postgresql"
        pg_svc.product = "PostgreSQL DB"
        pg_svc.version = "15.4"
        pg_svc.family = ServiceFamily.DATABASE
        pg_svc.nse_cves = ["CVE-2007-3280"]

        modules = [
            "exploit/aix/rpc_cmsd_opcode21",
            "exploit/linux/mysql/mysql_yassl_hello",
            "exploit/linux/redis/redis_debian_sandbox_escape",
            "exploit/linux/postgres/postgres_payload",
        ]

        ranked = self.matcher.match_port(
            target,
            pg_svc,
            modules,
            module_metadata={
                "exploit/linux/postgres/postgres_payload": {
                    "cves": ["CVE-2007-3280"],
                },
            },
        )
        matched_names = [c.module for c in ranked]
        self.assertEqual(matched_names, ["exploit/linux/postgres/postgres_payload"])

    def test_cve_year_in_http_date_does_not_match_module_tokens(self) -> None:
        target = HostTarget(ip="127.0.0.1")
        svc = target.get_or_create_port(8081, "tcp")
        svc.service_name = "http"
        svc.product = "Golang net/http server"
        svc.cpe = ["cpe:/a:golang:go"]
        svc.family = ServiceFamily.WEB
        svc.add_clue(Clue(
            source="nmap", kind="http_header", value="Date: Thu, 26 Nov 2026 12:16:15 GMT",
        ))

        self.assertEqual(
            self.matcher.match_port(
                target,
                svc,
                ["exploit/linux/http/example_cve_2026_12345"],
            ),
            [],
        )


    def test_freebsd_target_is_not_misclassified_as_linux(self) -> None:
        target = HostTarget(ip="192.0.2.80", os_name="FreeBSD 13.2")
        svc = target.get_or_create_port(22)
        svc.service_name = "ssh"
        svc.product = "OpenSSH"
        svc.family = ServiceFamily.SSH

        bsd_module = "exploit/freebsd/ssh/openssh_variant"
        linux_module = "exploit/linux/ssh/openssh_variant"
        ranked = self.matcher.match_port(
            target,
            svc,
            [bsd_module, linux_module],
            module_metadata={
                bsd_module: {"platforms": ["freebsd"]},
                linux_module: {"platforms": ["linux"]},
            },
        )
        self.assertEqual([candidate.module for candidate in ranked], [bsd_module])

    def test_bsd_service_fingerprint_is_separate_from_linux(self) -> None:
        target = HostTarget(ip="192.0.2.81")
        svc = target.get_or_create_port(22)
        svc.service_name = "ssh"
        svc.product = "OpenSSH"
        svc.extrainfo = "FreeBSD"
        svc.family = ServiceFamily.SSH

        bsd_module = "exploit/freebsd/ssh/openssh_variant"
        linux_module = "exploit/linux/ssh/openssh_variant"
        ranked = self.matcher.match_port(
            target,
            svc,
            [bsd_module, linux_module],
            module_metadata={
                bsd_module: {"platforms": ["bsd"]},
                linux_module: {"platforms": ["linux"]},
            },
        )
        self.assertEqual([candidate.module for candidate in ranked], [bsd_module])

    def test_confident_host_architecture_filters_incompatible_module(self) -> None:
        target = HostTarget(
            ip="192.0.2.82",
            architecture="x86_64",
            architecture_accuracy=95,
        )
        svc = target.get_or_create_port(80)
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.family = ServiceFamily.WEB
        x86_module = "exploit/multi/http/apache_variant_x86"
        x64_module = "exploit/multi/http/apache_variant_x64"

        ranked = self.matcher.match_port(
            target,
            svc,
            [x86_module, x64_module],
            module_metadata={
                x86_module: {"architectures": ["x86"]},
                x64_module: {"architectures": ["x64"]},
            },
        )
        self.assertEqual([candidate.module for candidate in ranked], [x64_module])

    def test_low_confidence_architecture_does_not_filter_modules(self) -> None:
        target = HostTarget(
            ip="192.0.2.83",
            architecture="x86",
            architecture_accuracy=65,
        )
        svc = target.get_or_create_port(80)
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.family = ServiceFamily.WEB
        x86_module = "exploit/multi/http/apache_variant_x86"
        x64_module = "exploit/multi/http/apache_variant_x64"

        ranked = self.matcher.match_port(
            target,
            svc,
            [x86_module, x64_module],
            module_metadata={
                x86_module: {"architectures": ["x86"]},
                x64_module: {"architectures": ["x64"]},
            },
        )
        self.assertEqual({candidate.module for candidate in ranked}, {x86_module, x64_module})

    def test_missing_module_architecture_metadata_is_not_a_mismatch(self) -> None:
        target = HostTarget(
            ip="192.0.2.84",
            architecture="x86_64",
            architecture_accuracy=95,
        )
        svc = target.get_or_create_port(80)
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.family = ServiceFamily.WEB
        module = "exploit/multi/http/apache_dynamic_arch"

        ranked = self.matcher.match_port(target, svc, [module])
        self.assertEqual([candidate.module for candidate in ranked], [module])

    def test_family_similarity_alone_does_not_create_candidates(self) -> None:
        target = HostTarget(ip="192.0.2.10")
        svc = target.get_or_create_port(80, "tcp")
        svc.service_name = "http"
        svc.family = ServiceFamily.WEB

        modules = [
            "exploit/multi/http/apache_james_file_upload",
            "exploit/multi/http/apache_superset_cookie_sig_rce",
            "exploit/multi/http/apache_apisix_api_gateway",
        ]
        self.assertEqual(self.matcher.match_port(target, svc, modules), [])

    def test_host_level_clues_do_not_leak_between_services(self) -> None:
        target = HostTarget(ip="192.0.2.11")
        target.clues.append(
            Clue(source="nmap_nse", kind="product", value="WordPress", confidence=0.9)
        )
        svc = target.get_or_create_port(22, "tcp")
        svc.service_name = "ssh"
        svc.product = "OpenSSH"
        svc.version = "9.2"
        svc.family = ServiceFamily.SSH

        modules = ["exploit/unix/webapp/wordpress_plugin_upload"]
        self.assertEqual(self.matcher.match_port(target, svc, modules), [])

if __name__ == "__main__":
    unittest.main()
