"""Tests for safe extraction of local Metasploit module metadata."""
from __future__ import annotations

import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from core.models import HostTarget, ServiceFamily
from scanner.matcher import StrictCandidateMatcher
from verifier.module_metadata import discover_msf_module_metadata, parse_module_source


class ModuleMetadataTests(unittest.TestCase):
    def test_extracts_rank_target_and_safety_notes(self) -> None:
        parsed = parse_module_source("""
Rank = ExcellentRanking
DefaultTarget = 1
Targets = [
  ['Linux x64', { 'Platform' => 'linux', 'Arch' => 'x64', 'Payload' => 'linux/x64/shell' }],
  ['Linux x86', { 'Platform' => 'linux', 'Arch' => 'x86' }]
]
Notes = {
  'SideEffects' => [ ARTIFACTS_ON_DISK ],
  'Stability' => [ CRASH_SERVICE_RESTARTS ],
  'Reliability' => [ REPEATABLE_SESSION ],
}
""")
        self.assertEqual(parsed["rank"], "excellent")
        self.assertEqual(parsed["default_target"], 1)
        self.assertEqual(parsed["targets"], ["Linux x64", "Linux x86"])
        self.assertEqual(parsed["side_effects"], ["ARTIFACTS_ON_DISK"])
        self.assertEqual(parsed["stability"], ["CRASH_SERVICE_RESTARTS"])
        self.assertEqual(parsed["reliability"], ["REPEATABLE_SESSION"])

    def test_extracts_cve_and_simple_platform_declaration(self) -> None:
        parsed = parse_module_source("""
class MetasploitModule < Msf::Exploit::Remote
  Platform = [ 'windows' ]
  Arch = [ ARCH_X86, ARCH_X64 ]
  Targets = [ ['Windows XP', {}] ]
  References = [
    [ 'CVE', '2024-12345' ]
  ]
end
""")
        self.assertEqual(parsed["platforms"], ["windows"])
        self.assertEqual(parsed["architectures"], ["x64", "x86"])
        self.assertEqual(parsed["targets"], ["Windows XP"])
        self.assertEqual(parsed["cves"], ["CVE-2024-12345"])
        hash_style = parse_module_source("""
update_info(info,
  'Platform' => Msf::Module::Platform::Win,
  'Arch' => ARCH_X64,
  'Targets' => [ ['Windows Server', {}] ],
  'References' => [ ['CVE', '2022-12345'] ]
)
""")
        self.assertEqual(hash_style["platforms"], ["win"])
        self.assertEqual(hash_style["architectures"], ["x64"])
        self.assertEqual(hash_style["targets"], ["Windows Server"])
        self.assertEqual(hash_style["cves"], ["CVE-2022-12345"])
        local_meta = parse_module_source("""
class MetasploitModule < Msf::Exploit::Local
  Privileged = true
  SessionTypes = [ 'meterpreter', 'shell' ]
end
""")
        self.assertEqual(local_meta["module_type"], "local")
        self.assertEqual(local_meta["module_scope"], "local")
        self.assertIs(local_meta["privileged"], True)
        self.assertEqual(local_meta["session_types"], ["meterpreter", "shell"])
        self.assertEqual(local_meta["check_support"], "unknown")
        explicit_check = parse_module_source("""\nclass MetasploitModule < Msf::Exploit::Remote\n  def check\n    CheckCode::Safe\n  end\nend\n""")
        self.assertEqual(explicit_check["check_support"], "supported")
        comment_only = parse_module_source("# def check\n# check is not implemented here")
        self.assertEqual(comment_only["check_support"], "unknown")
        remote_meta = parse_module_source("""
class MetasploitModule < Msf::Exploit::Remote
  'Privileged' => false
  'SessionTypes' => [ 'shell' ]
end
""")
        self.assertEqual(remote_meta["module_type"], "remote")
        self.assertEqual(remote_meta["module_scope"], "remote")
        included_remote = parse_module_source("""
class MetasploitModule < Msf::Exploit
  include Msf::Exploit::Remote::HttpClient
end
""")
        self.assertEqual(included_remote["module_scope"], "remote")
        self.assertIs(remote_meta["privileged"], False)
        self.assertEqual(remote_meta["session_types"], ["shell"])
        incidental = parse_module_source("# CVE-2020-99999 is only mentioned in a comment")
        self.assertEqual(incidental["cves"], [])

    def test_discovers_metadata_from_local_module_tree(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            module_file = Path(temp_dir) / "linux" / "local_test.rb"
            module_file.parent.mkdir(parents=True)
            module_file.write_text(
                "Platform = ['linux']\nReferences = [['CVE', '2023-12345']]\n",
                encoding="utf-8",
            )
            with patch.dict("os.environ", {"XDG_CACHE_HOME": str(Path(temp_dir) / "cache")}):
                metadata = discover_msf_module_metadata(
                    ["exploit/linux/local_test"],
                    custom_roots=[temp_dir],
                )
        self.assertEqual(metadata["exploit/linux/local_test"]["platforms"], ["linux"])
        self.assertEqual(metadata["exploit/linux/local_test"]["cves"], ["CVE-2023-12345"])

    def test_unchanged_module_metadata_uses_local_cache(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "modules"
            module_file = root / "linux" / "local_test.rb"
            module_file.parent.mkdir(parents=True)
            module_file.write_text("Platform = ['linux']\n", encoding="utf-8")
            with patch.dict("os.environ", {"XDG_CACHE_HOME": str(Path(temp_dir) / "cache")}), patch(
                "verifier.module_metadata.parse_module_source",
                wraps=parse_module_source,
            ) as parse:
                discover_msf_module_metadata(["exploit/linux/local_test"], custom_roots=[str(root)])
                discover_msf_module_metadata(["exploit/linux/local_test"], custom_roots=[str(root)])
            parse.assert_called_once()

    def test_metadata_cve_reference_can_support_service_cve_match(self) -> None:
        target = HostTarget(ip="192.0.2.20")
        svc = target.get_or_create_port(80)
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.family = ServiceFamily.WEB
        svc.nse_cves = ["CVE-2024-12345"]
        module = "exploit/multi/http/generic_issue"

        ranked = StrictCandidateMatcher().match_port(
            target,
            svc,
            [module],
            module_metadata={
                module: {
                    "cves": ["CVE-2024-12345"],
                    "platforms": [],
                    "module_type": "local",
                    "privileged": True,
                    "session_types": ["meterpreter"],
                    "check_support": "supported",
                }
            },
        )
        self.assertEqual([candidate.module for candidate in ranked], [module])
        self.assertIn("CVE-2024-12345", ranked[0].matched_cves)
        self.assertEqual(ranked[0].module_type, "local")
        self.assertEqual(ranked[0].module_scope, "local")
        self.assertTrue(ranked[0].supports_check)
        self.assertEqual(ranked[0].check_support, "supported")
        self.assertIn("Local exploit: requires an existing session", ranked[0].prerequisites)
        self.assertIn("Requires elevated privileges", ranked[0].prerequisites)
        self.assertIn("Required session type(s): meterpreter", ranked[0].prerequisites)

    def test_explicit_windows_module_is_rejected_for_linux_target(self) -> None:
        target = HostTarget(ip="192.0.2.21", os_name="Linux")
        svc = target.get_or_create_port(80)
        svc.service_name = "http"
        svc.product = "Apache httpd"
        svc.family = ServiceFamily.WEB
        svc.nse_cves = ["CVE-2024-12345"]
        module = "exploit/multi/http/generic_issue"

        ranked = StrictCandidateMatcher().match_port(
            target,
            svc,
            [module],
            module_metadata={module: {"cves": ["CVE-2024-12345"], "platforms": ["windows"]}},
        )
        self.assertEqual(ranked, [])


if __name__ == "__main__":
    unittest.main()
