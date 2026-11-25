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