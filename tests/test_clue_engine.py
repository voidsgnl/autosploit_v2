"""Unit tests for ClueEngine clue extraction, family classification, and follow-ups."""

from __future__ import annotations

import unittest

from core.models import Clue, HostTarget, PortService, ServiceFamily
from scanner.clue_engine import ClueEngine, classify_service_family, extract_cves_from_text


class ClueEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = ClueEngine()

    def test_classify_service_family(self) -> None:
        self.assertEqual(classify_service_family(80, "tcp", "http", "Apache httpd"), ServiceFamily.WEB)
        self.assertEqual(classify_service_family(22, "tcp", "ssh", "OpenSSH"), ServiceFamily.SSH)
        self.assertEqual(classify_service_family(445, "tcp", "microsoft-ds", "Samba"), ServiceFamily.SMB)
        self.assertEqual(classify_service_family(3306, "tcp", "mysql", "MySQL"), ServiceFamily.DATABASE)
        self.assertEqual(classify_service_family(21, "tcp", "ftp", "vsftpd"), ServiceFamily.FTP)
        self.assertEqual(classify_service_family(3389, "tcp", "ms-wbt-server", "xrdp"), ServiceFamily.REMOTE_ACCESS)

    def test_ingest_extracts_cves_and_clues(self) -> None:
        target = HostTarget(ip="10.10.10.5", os_name="Linux", os_accuracy=95)
        svc = target.get_or_create_port(80, "tcp")
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.version = "2.4.49"
        svc.nse_scripts["http-vuln-cve2021-41773"] = "VULNERABLE: Path traversal CVE-2021-41773"

        self.engine.ingest_port_service(target, svc, source="nmap_sv")

        self.assertEqual(svc.family, ServiceFamily.WEB)
        self.assertIn("CVE-2021-41773", svc.nse_cves)
        self.assertTrue(any(c.kind == "product" and c.value == "Apache httpd" for c in svc.clues))
        self.assertTrue(any(c.kind == "version" and c.value == "2.4.49" for c in svc.clues))
        self.assertTrue(any(c.kind == "cve" and c.value == "CVE-2021-41773" for c in svc.clues))

    def test_ingest_recognizes_dvwa_and_security_level(self) -> None:
        target = HostTarget(ip="127.0.0.1")
        svc = target.get_or_create_port(4280, "tcp")
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.family = ServiceFamily.WEB
        svc.nse_scripts = {
            "http-title": "Login :: Damn Vulnerable Web Application (DVWA) v1.10 *Develop...",
            "http-headers": "Set-Cookie: PHPSESSID=redacted; path=/\nSet-Cookie: security=low",
            "http-cookie-flags": "/:\n  PHPSESSID:\n    httponly flag not set",
        }

        self.engine.ingest_port_service(target, svc, source="nmap_sv")

        app = next(clue for clue in svc.clues if clue.kind == "web_application")
        setting = next(clue for clue in svc.clues if clue.kind == "web_app_setting")
        self.assertEqual(app.value, "DVWA")
        self.assertEqual(app.metadata["version"], "1.10")
        self.assertEqual(setting.value, "security=low")
        self.assertTrue(any(
            clue.value == "session cookie missing HttpOnly"
            for clue in svc.clues
        ))

    def test_dvwa_follow_up_runs_safe_cookie_and_header_checks(self) -> None:
        svc = PortService(
            port=4280,
            protocol="tcp",
            service_name="http",
            product="Apache httpd",
            family=ServiceFamily.WEB,
            nse_scripts={
                "http-title": "Login :: Damn Vulnerable Web Application (DVWA) v1.10",
            },
        )

        scripts = self.engine.follow_up_scripts_for_port(svc)

        self.assertIn("http-cookie-flags", scripts)
        self.assertIn("http-security-headers", scripts)

    def test_follow_up_scripts_run_once_per_port(self) -> None:
        svc = PortService(port=445, protocol="tcp", service_name="microsoft-ds", product="Samba")
        svc.family = ServiceFamily.SMB

        first = self.engine.follow_up_scripts_for_port(svc)
        self.assertIn("smb-os-discovery", first)

        svc.follow_up_ran = True
        second = self.engine.follow_up_scripts_for_port(svc)
        self.assertEqual(second, [])

    def test_http_title_does_not_trigger_general_directory_enumeration(self) -> None:
        apache = PortService(
            port=80, protocol="tcp", service_name="http",
            product="Apache httpd", family=ServiceFamily.WEB,
        )
        apache.add_clue(Clue(source="nmap", kind="http_title", value="Apache default page"))
        scripts = self.engine.follow_up_scripts_for_port(apache)
        self.assertIn("http-methods", scripts)
        self.assertNotIn("http-enum", scripts)

        wordpress = PortService(
            port=8080, protocol="tcp", service_name="http",
            product="WordPress", family=ServiceFamily.WEB,
        )
        scripts = self.engine.follow_up_scripts_for_port(wordpress)
        self.assertIn("http-enum", scripts)
        self.assertIn("http-wordpress-enum", scripts)

    def test_https_follow_up_includes_cipher_enumeration(self) -> None:
        https = PortService(
            port=443, protocol="tcp", service_name="https",
            product="nginx", family=ServiceFamily.WEB,
        )
        scripts = self.engine.follow_up_scripts_for_port(https)
        self.assertIn("ssl-enum-ciphers", scripts)

    def test_extract_cves_deduplicates_and_normalizes(self) -> None:
        raw = "Found cve-2017-0144 and CVE-2017-0144 plus CVE-2021-44228."
        self.assertEqual(extract_cves_from_text(raw), ["CVE-2017-0144", "CVE-2021-44228"])


if __name__ == "__main__":
    unittest.main()
