"""Conservative extraction of static metadata from local Metasploit module files.

This intentionally parses only simple declarations and CVE references. It never
executes Ruby code; unknown or dynamic declarations remain unknown.
"""
from __future__ import annotations

import os
import re
import shutil
from pathlib import Path
from typing import Any

CVE_REFERENCE_RE = re.compile(
    r"""['"]CVE['"]\s*,\s*['"](\d{4}-\d{4,7})['"]""", re.IGNORECASE
)
PLATFORM_RE = re.compile(
    r"""(?:^\s*Platform\s*=\s*(?:\[([^\]]*)\]|([^\n]+))|['"]?Platform['"]?\s*=>\s*(?:\[([^\]]*)\]|([^,\n]+)))""",
    re.MULTILINE,
)
QUOTED_RE = re.compile(r"""['"]([A-Za-z0-9_+-]+)['"]""")
TARGET_NAME_RE = re.compile(r"""['"]([^'"]+)['"]""")
CONSTANT_RE = re.compile(r"\b(?:Msf::)?(?:Module::)?Platform::([A-Za-z0-9_]+)")
ARCH_RE = re.compile(
    r"""(?:^\s*Arch\s*=\s*(?:\[([^\]]*)\]|([^\n]+))|['"]?Arch['"]?\s*=>\s*(?:\[([^\]]*)\]|([^,\n]+)))""",
    re.MULTILINE,
)
TARGETS_RE = re.compile(
    r"""(?:^\s*Targets\s*=\s*\[([\s\S]{0,2048}?)\]|['"]?Targets['"]?\s*=>\s*\[([\s\S]{0,2048}?)\])""",
    re.MULTILINE,
)

MODULE_TYPE_RE = re.compile(
    r"\bclass\s+MetasploitModule\s*<\s*(?:Msf::)?Exploit::(Local|Remote)\b",
    re.IGNORECASE,
)
PRIVILEGED_RE = re.compile(
    r"""(?:^\s*Privileged\s*=\s*(true|false)\b|['"]Privileged['"]\s*=>\s*(true|false)\b)""",
    re.MULTILINE | re.IGNORECASE,
)
CHECK_METHOD_RE = re.compile(r"^\s*def\s+check(?:\s|\(|$)", re.MULTILINE)
SESSION_TYPES_RE = re.compile(
    r"""(?:^\s*SessionTypes\s*=\s*\[([^\]]*)\]|['"]SessionTypes['"]\s*=>\s*\[([^\]]*)\])""",
    re.MULTILINE,
)

def _module_roots(custom_roots: list[str] | None = None, msf_path: str = "") -> list[Path]:
    roots: list[Path] = []
    for raw in custom_roots or []:
        path = Path(raw).expanduser()
        if path.is_dir():
            roots.append(path)

    binary = msf_path or shutil.which("msfconsole") or ""
    if binary:
        base = Path(binary).expanduser().resolve().parent.parent
        roots.extend((base / "modules" / "exploits",
                      base / "embedded" / "framework" / "modules" / "exploits"))

    env_root = os.environ.get("MSF_MODULES_PATH", "").strip()
    if env_root:
        path = Path(env_root).expanduser()
        roots.append(path / "exploits" if path.name == "modules" else path)

    roots.extend((
        Path("/opt/metasploit-framework/embedded/framework/modules/exploits"),
        Path("/usr/share/metasploit-framework/modules/exploits"),
        Path("/usr/local/share/metasploit-framework/modules/exploits"),
    ))

    unique: list[Path] = []
    seen: set[str] = set()
    for root in roots:
        try:
            resolved = root.resolve()
        except OSError:
            continue
        key = os.path.normcase(str(resolved))
        if resolved.is_dir() and key not in seen:
            seen.add(key)
            unique.append(resolved)
    return unique

def parse_module_source(source: str) -> dict[str, Any]:
    """Extract CVE references and explicit platform labels without evaluating Ruby."""
    # Only accept CVEs in explicit Metasploit References entries; a CVE
    # mentioned incidentally in comments or prose is not module metadata.
    cves = sorted({
        "CVE-" + match.group(1).upper()
        for match in CVE_REFERENCE_RE.finditer(source or "")
    })
    platforms: set[str] = set()
    match = PLATFORM_RE.search(source or "")
    if match:
        declaration = next((value for value in match.groups() if value is not None), "")
        platforms.update(value.lower() for value in QUOTED_RE.findall(declaration))
        platforms.update(value.lower() for value in CONSTANT_RE.findall(declaration))

    arch_match = ARCH_RE.search(source or "")
    arch_decl = next((value for value in arch_match.groups() if value is not None), "") if arch_match else ""
    architectures = sorted({value.lower() for value in QUOTED_RE.findall(arch_decl)})
    if not architectures and arch_decl:
        architectures = sorted({value.lower() for value in re.findall(r"\bARCH_([A-Za-z0-9_]+)", arch_decl)})

    targets_match = TARGETS_RE.search(source or "")
    target_decl = next((value for value in targets_match.groups() if value is not None), "") if targets_match else ""
    target_names = []
    if target_decl:
        target_names = list(dict.fromkeys(
            value.strip() for value in TARGET_NAME_RE.findall(target_decl) if value.strip()
        ))

    module_type_match = MODULE_TYPE_RE.search(source or "")
    module_type = module_type_match.group(1).lower() if module_type_match else ""
    privileged_match = PRIVILEGED_RE.search(source or "")
    privileged_value = None
    if privileged_match:
        raw_privileged = next(
            (value for value in privileged_match.groups() if value is not None), ""
        ).lower()
        privileged_value = raw_privileged == "true"
    session_match = SESSION_TYPES_RE.search(source or "")
    session_decl = next(
        (value for value in session_match.groups() if value is not None), ""
    ) if session_match else ""
    session_types = sorted({
        value.lower() for value in QUOTED_RE.findall(session_decl)
    })
    # Only an explicit method definition is positive static evidence. Absence
    # is unknown because a usable check may be inherited from a parent class.
    check_support = "supported" if CHECK_METHOD_RE.search(source or "") else "unknown"

    return {
        "cves": cves,
        "platforms": sorted(platforms),
        "architectures": architectures,
        "targets": target_names,
        "module_type": module_type,
        "privileged": privileged_value,
        "session_types": session_types,
        "check_support": check_support,
    }

def discover_msf_module_metadata(
    module_paths: list[str],
    custom_roots: list[str] | None = None,
    msf_path: str = "",
) -> dict[str, dict[str, Any]]:
    """Map discovered exploit module paths to safely parsed local source metadata."""
    wanted = set(module_paths)
    metadata: dict[str, dict[str, Any]] = {}
    for root in _module_roots(custom_roots, msf_path):
        for current, dirs, files in os.walk(root):
            dirs.sort()
            for filename in files:
                if not filename.endswith(".rb"):
                    continue
                path = Path(current, filename)
                rel = path.relative_to(root).with_suffix("").as_posix()
                module_name = "exploit/" + rel
                if module_name not in wanted or module_name in metadata:
                    continue
                try:
                    source = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                metadata[module_name] = parse_module_source(source)
    return metadata
