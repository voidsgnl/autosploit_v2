"""Conservative extraction of static metadata from local Metasploit module files.

This intentionally parses only simple declarations and CVE references. It never
executes Ruby code; unknown or dynamic declarations remain unknown.
"""
from __future__ import annotations

import os
import json
import re
import shutil
from pathlib import Path
from typing import Any

MODULE_METADATA_CACHE_SCHEMA = 3

CVE_REFERENCE_RE = re.compile(
    r"""['"]CVE['"]\s*,\s*['"](\d{4}-\d{4,7})['"]""", re.IGNORECASE
)
PLATFORM_RE = re.compile(
    r"""(?:^\s*Platform\s*=\s*(?:\[([^\]]*)\]|([^\n]+))|['"]?Platform['"]?\s*=>\s*(?:\[([^\]]*)\]|([^,\n]+)))""",
    re.MULTILINE,
)
QUOTED_RE = re.compile(r"""['"]([A-Za-z0-9_+-]+)['"]""")
CONSTANT_RE = re.compile(r"\b(?:Msf::)?(?:Module::)?Platform::([A-Za-z0-9_]+)")
ARCH_RE = re.compile(
    r"""(?:^\s*Arch\s*=\s*(?:\[([^\]]*)\]|([^\n]+))|['"]?Arch['"]?\s*=>\s*(?:\[([^\]]*)\]|([^,\n]+)))""",
    re.MULTILINE,
)
TARGETS_START_RE = re.compile(
    r"""(?:^\s*Targets\s*=\s*\[|['"]?Targets['"]?\s*=>\s*\[)""",
    re.MULTILINE,
)

MODULE_TYPE_RE = re.compile(
    r"\bclass\s+MetasploitModule\s*<\s*(?:Msf::)?Exploit::(Local|Remote)\b",
    re.IGNORECASE,
)
REMOTE_SCOPE_RE = re.compile(
    r"\b(?:include|prepend)\s+(?:Msf::)?Exploit::Remote(?:::|\b)",
    re.IGNORECASE,
)
LOCAL_SCOPE_RE = re.compile(
    r"\b(?:include|prepend)\s+(?:Msf::)?Exploit::Local(?:::|\b)",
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
RANK_RE = re.compile(
    r"(?:^\s*Rank\s*=\s*([A-Za-z]+Ranking)\b|['\"]Rank['\"]\s*=>\s*([A-Za-z]+Ranking)\b)",
    re.MULTILINE,
)
DEFAULT_TARGET_RE = re.compile(
    r"(?:^\s*DefaultTarget\s*=\s*(\d+)\b|['\"]DefaultTarget['\"]\s*=>\s*(\d+)\b)",
    re.MULTILINE,
)


def _extract_note_values(source: str, key: str) -> list[str]:
    match = re.search(
        rf"['\"]{re.escape(key)}['\"]\s*=>\s*(\[[^\]]*\]|[A-Z][A-Z0-9_]*)",
        source or "",
    )
    if not match:
        return []
    declaration = match.group(1)
    values = QUOTED_RE.findall(declaration)
    values.extend(re.findall(r"\b[A-Z][A-Z0-9_]+\b", declaration))
    return sorted(set(values))


def _extract_balanced_array(source: str, start: int, max_length: int = 4096) -> str:
    """Return a Ruby array body while respecting nested brackets and strings."""
    depth = 0
    quote = ""
    escaped = False
    for index in range(start, min(len(source), start + max_length)):
        char = source[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in ("'", '"'):
            quote = char
        elif char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return source[start + 1:index]
    return ""


def _extract_target_names(declaration: str) -> list[str]:
    """Read only the first string in each target tuple, ignoring nested options."""
    names: list[str] = []
    square_depth = 0
    curly_depth = 0
    quote = ""
    escaped = False
    capture = False
    value: list[str] = []
    current_name = ""

    for char in declaration:
        if quote:
            if escaped:
                if capture:
                    value.append(char)
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
                if capture:
                    current_name = "".join(value).strip()
                    capture = False
            elif capture:
                value.append(char)
            continue

        if char in ("'", '"'):
            quote = char
            capture = square_depth == 1 and curly_depth == 0 and not current_name
            if capture:
                value = []
        elif char == "[":
            if square_depth == 0:
                current_name = ""
            square_depth += 1
        elif char == "]":
            square_depth -= 1
            if square_depth == 0 and current_name:
                if current_name not in names:
                    names.append(current_name)
                current_name = ""
        elif char == "{":
            curly_depth += 1
        elif char == "}":
            curly_depth = max(0, curly_depth - 1)

    return names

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

    targets_match = TARGETS_START_RE.search(source or "")
    target_decl = _extract_balanced_array(source or "", targets_match.end() - 1) if targets_match else ""
    target_names = _extract_target_names(target_decl) if target_decl else []

    module_type_match = MODULE_TYPE_RE.search(source or "")
    module_type = module_type_match.group(1).lower() if module_type_match else ""
    if not module_type:
        if REMOTE_SCOPE_RE.search(source or ""):
            module_type = "remote"
        elif LOCAL_SCOPE_RE.search(source or ""):
            module_type = "local"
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
    rank_match = RANK_RE.search(source or "")
    rank_raw = next((value for value in rank_match.groups() if value), "") if rank_match else ""
    rank = rank_raw.removesuffix("Ranking").lower() or "unknown"
    default_target_match = DEFAULT_TARGET_RE.search(source or "")
    default_target_raw = next(
        (value for value in default_target_match.groups() if value), ""
    ) if default_target_match else ""

    return {
        "cves": cves,
        "platforms": sorted(platforms),
        "architectures": architectures,
        "targets": target_names,
        "rank": rank,
        "default_target": int(default_target_raw) if default_target_raw else None,
        "side_effects": _extract_note_values(source or "", "SideEffects"),
        "stability": _extract_note_values(source or "", "Stability"),
        "reliability": _extract_note_values(source or "", "Reliability"),
        "module_type": module_type,
        "module_scope": module_type if module_type in {"remote", "local"} else "unknown",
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
    cache_base = Path(
        os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache"))
    ).expanduser()
    cache_file = cache_base / "autosploit_v2" / "msf_module_metadata.json"
    try:
        cache = json.loads(cache_file.read_text(encoding="utf-8"))
        if not isinstance(cache, dict):
            cache = {}
    except (OSError, json.JSONDecodeError):
        cache = {}
    cache_updated = dict(cache)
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
                cache_key = str(path.resolve())
                try:
                    stat = path.stat()
                except OSError:
                    continue
                cached = cache.get(cache_key)
                if (
                    isinstance(cached, dict)
                    and cached.get("schema") == MODULE_METADATA_CACHE_SCHEMA
                    and cached.get("mtime_ns") == stat.st_mtime_ns
                    and cached.get("size") == stat.st_size
                    and isinstance(cached.get("metadata"), dict)
                ):
                    parsed = cached["metadata"]
                else:
                    try:
                        source = path.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    parsed = parse_module_source(source)
                    cache_updated[cache_key] = {
                        "schema": MODULE_METADATA_CACHE_SCHEMA,
                        "mtime_ns": stat.st_mtime_ns,
                        "size": stat.st_size,
                        "metadata": parsed,
                    }
                metadata[module_name] = parsed
    try:
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        temp_file = cache_file.with_suffix(".json.tmp")
        temp_file.write_text(json.dumps(cache_updated), encoding="utf-8")
        temp_file.replace(cache_file)
    except OSError:
        pass
    return metadata
