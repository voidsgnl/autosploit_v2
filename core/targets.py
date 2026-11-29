"""Target parsing, CIDR expansion, and file loading for multi-host runs."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from core.models import HostTarget

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


@dataclass
class TargetInputError(ValueError):
    """User-facing target input warning with actionable examples."""

    warning: str
    examples: list[str] = field(default_factory=list)

    def __str__(self) -> str:
        return self.warning


def validate_origin_url(origin_url: str, authorized_targets: Iterable[str]) -> str:
    """Validate an explicit origin URL and require it to resolve within the target scope."""
    raw = str(origin_url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise TargetInputError(
            warning=f"Invalid --origin-url '{raw}'.",
            examples=["--origin-url https://192.0.2.10:8443/"],
        ) from exc
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise TargetInputError(
            warning="--origin-url must be an absolute http:// or https:// URL.",
            examples=["--origin-url https://192.0.2.10:8443/"],
        )
    if parsed.username or parsed.password or parsed.fragment:
        raise TargetInputError(
            warning="--origin-url must not contain credentials or a URL fragment.",
            examples=["--origin-url https://192.0.2.10:8443/"],
        )

    allowed = {str(item).strip().lower() for item in authorized_targets if str(item).strip()}
    host = parsed.hostname.lower()
    if host not in allowed:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise TargetInputError(
                warning=f"--origin-url host '{host}' is outside the authorized target scope.",
                examples=["Use an origin URL whose host matches an explicitly authorized target."],
            ) from None
        raise TargetInputError(
            warning=f"--origin-url host '{host}' is outside the authorized target scope.",
            examples=["Use an origin URL whose host matches an explicitly authorized target."],
        )
    return parsed.geturl()


def _looks_like_target_token(value: str) -> bool:
    cleaned = value.strip()
    if not cleaned:
        return False
    if "/" in cleaned:
        try:
            ipaddress.ip_network(cleaned, strict=False)
            return True
        except ValueError:
            return False
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return cleaned == "localhost" or bool(_HOSTNAME_RE.match(cleaned))


def _split_tokens(raw_items: Iterable[str]) -> list[str]:
    tokens: list[str] = []
    for item in raw_items:
        if not item:
            continue
        for part in re.split(r"[\s,]+", item.strip()):
            cleaned = part.strip()
            if cleaned:
                tokens.append(cleaned)
    return tokens


def load_target_file(file_path: str | Path) -> list[str]:
    """Load non-empty, non-comment target tokens from a file."""
    path = Path(file_path).expanduser()
    if not path.exists():
        raw_str = str(file_path)
        if _looks_like_target_token(raw_str):
            raise TargetInputError(
                warning=(
                    f"-T/--targets-file expects a path to a file containing targets, "
                    f"not a direct target or CIDR ('{raw_str}')."
                ),
                examples=[
                    f"sudo ./start.sh -t {raw_str}",
                    'printf "192.168.1.10\\n" > targets.txt && sudo ./start.sh -T targets.txt',
                ],
            )
        raise TargetInputError(
            warning=f"Targets file not found: '{path}'.",
            examples=[
                "sudo ./start.sh -t 127.0.0.1",
                'printf "127.0.0.1\\n" > targets.txt && sudo ./start.sh -T targets.txt',
            ],
        )

    if path.is_dir():
        raise TargetInputError(
            warning=f"Targets path '{path}' is a directory, not a file.",
            examples=[
                "sudo ./start.sh -T targets.txt",
                "sudo ./start.sh -t 127.0.0.1",
            ],
        )

    content = path.read_text(encoding="utf-8", errors="replace")
    tokens: list[str] = []
    for line in content.splitlines():
        code_part = line.split("#", 1)[0].strip()
        if code_part:
            tokens.extend(_split_tokens([code_part]))
    return tokens


def expand_target_token(token: str, max_hosts: int = 4096) -> list[str]:
    """Expand a single IP, CIDR range (such as /24), or hostname into target strings."""
    cleaned = token.strip()
    if not cleaned:
        return []

    if "/" in cleaned:
        try:
            network = ipaddress.ip_network(cleaned, strict=False)
        except ValueError as exc:
            raise TargetInputError(
                warning=f"Invalid CIDR range '{cleaned}'.",
                examples=[
                    "sudo ./start.sh -t 192.168.1.0/28",
                    "sudo ./start.sh -t 127.0.0.1",
                ],
            ) from exc

        if network.prefixlen in (32, 128):
            return [str(network.network_address)]
        host_count = max(network.num_addresses - 2, 0)
        if host_count > max_hosts:
            raise TargetInputError(
                warning=(
                    f"CIDR '{cleaned}' expands to {host_count} hosts, "
                    f"which exceeds --max-hosts ({max_hosts})."
                ),
                examples=[
                    "sudo ./start.sh -t 192.168.1.0/28",
                    f"sudo ./start.sh -t {cleaned} --max-hosts {host_count}",
                ],
            )
        return [str(ip) for ip in network.hosts()]

    try:
        return [str(ipaddress.ip_address(cleaned))]
    except ValueError:
        pass

    if cleaned == "localhost" or _HOSTNAME_RE.match(cleaned):
        return [cleaned]

    raise TargetInputError(
        warning=f"Unrecognized target '{token}'.",
        examples=[
            "sudo ./start.sh -t 127.0.0.1",
            "sudo ./start.sh -t 192.168.1.0/24",
            "sudo ./start.sh -T targets.txt",
        ],
    )


def resolve_targets(
    cli_targets: Iterable[str] | None = None,
    targets_file: str | Path | None = None,
    max_hosts: int = 4096,
) -> list[HostTarget]:
    """Resolve CLI targets and/or a target file into ordered, deduplicated HostTarget items."""
    raw_tokens: list[str] = []
    if targets_file:
        raw_tokens.extend(load_target_file(targets_file))
    if cli_targets:
        raw_tokens.extend(_split_tokens(cli_targets))

    resolved: list[HostTarget] = []
    seen: set[str] = set()

    for token in raw_tokens:
        for host_str in expand_target_token(token, max_hosts=max_hosts):
            key = host_str.lower()
            if key in seen:
                continue
            seen.add(key)
            resolved.append(HostTarget(ip=host_str))

    return resolved