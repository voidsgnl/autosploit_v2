"""Unit tests for StrictCandidateMatcher scoring, NVD range checks, and filtering."""

from __future__ import annotations

import unittest

from core.models import Clue, HostTarget, ServiceFamily
from scanner.matcher import StrictCandidateMatcher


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

        ranked = self.matcher.match_port(target, svc, modules, nvd_by_cve=nvd_by_cve)
        self.assertEqual([c.module for c in ranked], ["exploit/multi/http/apache_normalize_path_rce"])
        self.assertIn("CVE-2021-41773", ranked[0].matched_cves)
        self.assertGreaterEqual(ranked[0].score, 65.0)
        self.assertEqual(ranked[0].version_status, "affected")
        self.assertEqual(ranked[0].matched_version, "2.4.49")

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
        ranked = self.matcher.match_port(
            target, svc, ["exploit/multi/http/apache_generic"], nvd_by_cve=nvd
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
        ranked = self.matcher.match_port(
            target, svc, ["exploit/multi/http/apache_generic"], nvd_by_cve=nvd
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
        ranked = self.matcher.match_port(
            target, svc, ["exploit/multi/http/apache_generic"], nvd_by_cve=nvd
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
        ranked = self.matcher.match_port(
            target, svc, ["exploit/multi/http/apache_generic"], nvd_by_cve=nvd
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

    def test_database_subtype_and_linux_platform_isolation(self) -> None:
        target = HostTarget(ip="127.0.0.1", os_name="Linux", os_accuracy=95)
        pg_svc = target.get_or_create_port(5432, "tcp")
        pg_svc.service_name = "postgresql"
        pg_svc.product = "PostgreSQL DB"
        pg_svc.version = "15.4"
        pg_svc.family = ServiceFamily.DATABASE

        modules = [
            "exploit/aix/rpc_cmsd_opcode21",
            "exploit/linux/mysql/mysql_yassl_hello",
            "exploit/linux/redis/redis_debian_sandbox_escape",
            "exploit/linux/postgres/postgres_payload",
        ]

        ranked = self.matcher.match_port(target, pg_svc, modules)
        matched_names = [c.module for c in ranked]
        self.assertEqual(matched_names, ["exploit/linux/postgres/postgres_payload"])


    def test_freebsd_target_is_not_misclassified_as_linux(self) -> None:
        target = HostTarget(ip="192.0.2.80", os_name="FreeBSD 13.2")
        svc = target.get_or_create_port(22)
        svc.service_name = "ssh"
        svc.product = "OpenSSH"
        svc.family = ServiceFamily.SSH

        bsd_module = "exploit/freebsd/ssh/openssh_example"
        linux_module = "exploit/linux/ssh/openssh_example"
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

        bsd_module = "exploit/freebsd/ssh/openssh_example"
        linux_module = "exploit/linux/ssh/openssh_example"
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
        x86_module = "exploit/multi/http/apache_example_x86"
        x64_module = "exploit/multi/http/apache_example_x64"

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
        x86_module = "exploit/multi/http/apache_example_x86"
        x64_module = "exploit/multi/http/apache_example_x64"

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

    def test_host_wide_cve_is_not_assigned_to_every_service(self) -> None:
        target = HostTarget(ip="192.0.2.12")
        target.shodan_cves = ["CVE-2021-41773"]
        svc = target.get_or_create_port(22, "tcp")
        svc.service_name = "ssh"
        svc.product = "OpenSSH"
        svc.version = "9.2"
        svc.family = ServiceFamily.SSH

        modules = ["exploit/multi/http/apache_normalize_path_rce"]
        self.assertEqual(self.matcher.match_port(target, svc, modules), [])


if __name__ == "__main__":
    unittest.main()