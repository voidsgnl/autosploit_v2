"""Single-gate authorization helper for pre-scan and pre-exploitation approval."""

from __future__ import annotations

import sys
from typing import Iterable

from core.models import PipelineConfig, VerificationVerdict, VerdictStatus


def _prompt_yn(question: str, default_yes: bool = False) -> bool:
    """Prompt once on stdin; returns False in non-interactive mode unless explicitly allowed."""
    if not sys.stdin or not sys.stdin.isatty():
        return False
    suffix = "[Y/n]" if default_yes else "[y/N]"
    try:
        answer = input(f"{question} {suffix}: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    if not answer:
        return default_yes
    return answer in ("y", "yes")


def authorize_scan(targets: Iterable[str], config: PipelineConfig) -> bool:
    """Single authorization gate before active network reconnaissance begins."""
    target_list = [t.strip() for t in targets if t and t.strip()]
    if not target_list:
        return False
    if config.non_interactive:
        return True
    print(f"\n[AUTH GATE] Target scope ({len(target_list)}): {', '.join(target_list[:10])}"
          + (" ..." if len(target_list) > 10 else ""))
    print(f"[AUTH GATE] Workspace: {config.workspace} | Mode: {'dry-run' if config.dry_run else 'live'}")
    return _prompt_yn("Authorize active scan against these in-scope targets?", default_yes=False)


def select_authorized_verdicts(
    verdicts: Iterable[VerificationVerdict],
    config: PipelineConfig,
) -> list[VerificationVerdict]:
    """Single authorization gate before any exploit module runs."""
    actionable = [
        v for v in verdicts
        if v.status in (VerdictStatus.CONFIRMED_VULNERABLE, VerdictStatus.LIKELY_VULNERABLE)
    ]
    if not actionable:
        return []
    if config.dry_run:
        for item in actionable:
            item.authorized_for_exploit = False
        return []
    if config.non_interactive:
        # Even in non-interactive mode, only auto-approve CONFIRMED_VULNERABLE when explicitly requested via flag
        return []

    print(f"\n[AUTH GATE] {len(actionable)} actionable candidate(s) ready for review:")
    for idx, item in enumerate(actionable, start=1):
        cves = ", ".join(item.candidate.matched_cves) or "n/a"
        print(
            f"  {idx}. {item.candidate.target_ip}:{item.candidate.port}/{item.candidate.protocol} "
            f"-> {item.candidate.module} [{item.status.value}, {item.confidence}] (CVEs: {cves})"
        )

    approved = _prompt_yn(
        f"Authorize exploitation of these {len(actionable)} candidate(s)?",
        default_yes=False,
    )
    for item in actionable:
        item.authorized_for_exploit = approved
    return actionable if approved else []