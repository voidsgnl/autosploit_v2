"""Rich-based progress decorators, warning blocks, and summary tables for AutoSploit."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Generator, Iterable

from rich.console import Console
from rich.padding import Padding
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

# ---------------------------------------------------------------------------
# Shared console – single instance so Live and regular print don't clash.
# ---------------------------------------------------------------------------
THEME = Theme(
    {
        "stage": "bold cyan",
        "ok": "bold green",
        "warn": "bold yellow",
        "err": "bold red",
        "dim": "dim white",
        "cve": "magenta",
        "accent": "bold bright_cyan",
        "score.high": "bold green",
        "score.mid": "yellow",
        "score.low": "dim white",
    }
)
console = Console(theme=THEME, highlight=False)


def _web_application_label(service: object) -> str:
    clues = getattr(service, "clues", []) or []
    apps: list[str] = []
    settings: list[str] = []
    for clue in clues:
        if clue.kind == "web_application":
            version = str(clue.metadata.get("version") or "").strip()
            label = f"{clue.value} {version}".strip()
            if label not in apps:
                apps.append(label)
        elif clue.kind == "web_app_setting" and clue.value not in settings:
            settings.append(clue.value)
    result = "; ".join(apps)
    if settings:
        result = f"{result} ({', '.join(settings)})" if result else ", ".join(settings)
    return result


# ---------------------------------------------------------------------------
# Progress builders (spinner for discovery, rich bar for bounded stages)
# ---------------------------------------------------------------------------
def _spinner_progress() -> Progress:
    return Progress(
        SpinnerColumn("arc", style="bold cyan"),
        TextColumn("[stage]{task.description}[/stage]"),
        TimeElapsedColumn(),
        TextColumn("• [accent]{task.fields[detail]}[/accent]"),
        console=console,
        transient=False,
    )


def _bar_progress(complete_style: str = "bold green") -> Progress:
    return Progress(
        SpinnerColumn("dots2", style="bold cyan"),
        TextColumn("[stage]{task.description}[/stage]"),
        BarColumn(
            bar_width=32,
            style="dim white",
            complete_style=complete_style,
            finished_style="bold green",
            pulse_style="cyan",
        ),
        MofNCompleteColumn(),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        TextColumn("• [dim]{task.fields[detail]}[/dim]"),
        console=console,
        transient=False,
    )


# ---------------------------------------------------------------------------
# Warning & example helper
# ---------------------------------------------------------------------------
def print_warning(warning: str, examples: Iterable[str] | None = None) -> None:
    """Render a clean, scannable warning block with optional command examples."""
    example_list = [ex.strip() for ex in (examples or []) if ex and ex.strip()]
    body = Text()
    body.append(warning.strip(), style="yellow")
    if example_list:
        body.append("\n\nExamples:\n", style="bold white")
        for idx, ex in enumerate(example_list):
            body.append(f"  $ {ex}", style="cyan")
            if idx < len(example_list) - 1:
                body.append("\n")

    console.print(
        Padding(
            Panel(
                body,
                title="[warn][!] Warning[/warn]",
                title_align="left",
                border_style="yellow",
                padding=(0, 1),
                expand=False,
            ),
            (0, 0, 0, 1),
        )
    )


# ---------------------------------------------------------------------------
# Public context managers
# ---------------------------------------------------------------------------
@contextmanager
def stage1_discovery(n_targets: int) -> Generator[tuple[Progress, object], None, None]:
    """Spinner progress for Stage 1 host/port discovery."""
    prog = _spinner_progress()
    with prog:
        task = prog.add_task(
            f"[1–2/4] Nmap discovery and service probing ({n_targets} target(s))",
            total=None,
            detail="initializing",
        )
        try:
            yield prog, task  # type: ignore[misc]
        finally:
            prog.update(task, description="[1–2/4] Nmap scanning", detail="done")


@contextmanager
def stage2_deep_probe(n_hosts: int) -> Generator[tuple[Progress, object], None, None]:
    """Bar progress for Stage 2 deep probing, one tick per host."""
    prog = _bar_progress(complete_style="bold cyan")
    with prog:
        task = prog.add_task(
            "[2/4] Deep probing hosts",
            total=max(n_hosts, 1),
            detail="queued",
        )
        try:
            yield prog, task  # type: ignore[misc]
        finally:
            prog.update(task, detail="complete")


@contextmanager
def stage3_matching(n_services: int) -> Generator[tuple[Progress, object], None, None]:
    """Bar progress for Stage 3 candidate matching."""
    prog = _bar_progress(complete_style="bold magenta")
    with prog:
        task = prog.add_task(
            "[3/4] Matching candidates",
            total=max(n_services, 1),
            detail="scoring",
        )
        try:
            yield prog, task  # type: ignore[misc]
        finally:
            prog.update(task, detail="complete")


@contextmanager
def stage4_verification(n_candidates: int) -> Generator[tuple[Progress, object], None, None]:
    """Bar progress for Stage 4 MSF verification."""
    prog = _bar_progress(complete_style="bold green")
    with prog:
        task = prog.add_task(
            "[4/4] Verifying candidates",
            total=max(n_candidates, 1),
            detail="checking",
        )
        try:
            yield prog, task  # type: ignore[misc]
        finally:
            prog.update(task, detail="complete")


# ---------------------------------------------------------------------------
# Pretty summary tables
# ---------------------------------------------------------------------------
def print_intel_table(targets: list) -> None:  # type: ignore[type-arg]
    """Render consolidated target intelligence as a Rich table."""
    table = Table(
        title="Consolidated Target Intelligence",
        show_header=True,
        header_style="bold cyan",
        border_style="dim white",
        row_styles=["", "dim"],
        expand=False,
    )
    table.add_column("Host", style="bold white", no_wrap=True)
    table.add_column("Port", justify="right", style="bold cyan", no_wrap=True)
    table.add_column("Service", style="white", no_wrap=True)
    table.add_column("Product / Version", style="bright_white")
    table.add_column("Web application", style="bright_white")
    table.add_column("CVEs", style="cve")

    for host in targets:
        hostname_str = f" ({host.hostname})" if getattr(host, "hostname", "") else ""
        host_label = f"{host.ip}{hostname_str}"
        services = [svc for svc in host.ports.values() if svc.state == "open"]
        if not services:
            known_ports = sorted(
                host.ports.values(), key=lambda svc: (svc.port, svc.protocol)
            )
            if known_ports:
                for idx, svc in enumerate(known_ports):
                    table.add_row(
                        host_label if idx == 0 else "",
                        f"{svc.port}/{svc.protocol}",
                        Text(svc.state, style="dim"),
                        "",
                        "",
                        "-",
                    )
            else:
                reachability = getattr(host, "reachability", "unknown")
                message = {
                    "up": "host responded; no open ports found",
                    "down": "Nmap reports host is down",
                    "no_response": "no response; host may be down or filtered",
                }.get(reachability, "no open services reported")
                table.add_row(host_label, "-", Text(message, style="dim"), "", "", "-")
            continue
        for idx, svc in enumerate(services):
            port_str = f"{svc.port}/{getattr(svc, 'protocol', 'tcp')}"
            product = getattr(svc, "product", "") or getattr(svc, "service_name", "") or "?"
            version = getattr(svc, "version", "") or ""
            banner = f"{product} {version}".strip()
            cves = ", ".join(getattr(svc, "nse_cves", []) or []) or "-"
            table.add_row(
                host_label if idx == 0 else "",
                port_str,
                getattr(svc, "service_name", ""),
                banner,
                _web_application_label(svc),
                cves,
            )

    console.print(table)


def print_candidates_table(candidates: list) -> None:  # type: ignore[type-arg]
    """Render candidate metadata in a Rich table; matches are not verification results."""
    table = Table(
        title="Candidate Matches (Unverified)",
        show_header=True,
        header_style="bold cyan",
        border_style="dim white",
        row_styles=["", "dim"],
        expand=True,
    )
    table.add_column("Score", justify="right", width=7, no_wrap=True)
    table.add_column("Target", style="bold white", width=22, no_wrap=True)
    table.add_column("Metasploit module", style="bright_white", ratio=2)
    table.add_column("Match evidence and module notes", ratio=3)

    for cand in candidates:
        score = cand.score
        if score >= 70:
            score_text = Text(f"▲ {score:.1f}", style="score.high")
        elif score >= 40:
            score_text = Text(f"◆ {score:.1f}", style="score.mid")
        else:
            score_text = Text(f"• {score:.1f}", style="score.low")
        target_str = f"{cand.target_ip}:{cand.port}/{cand.protocol}"
        cves = ", ".join(getattr(cand, "matched_cves", None) or getattr(cand, "cves", None) or []) or "none"
        module_cves = ", ".join(getattr(cand, "module_cves", []) or []) or "none"
        version_status = getattr(cand, "version_status", "unknown")
        version_label = {
            "affected": "affected",
            "outside_range": "outside range",
            "unknown": "unconfirmed",
        }.get(version_status, "unconfirmed")
        module_type = getattr(cand, "module_type", "unknown") or "unknown"
        module_scope = getattr(cand, "module_scope", "unknown") or "unknown"
        module_rank = getattr(cand, "module_rank", "unknown") or "unknown"
        side_effects = ", ".join(getattr(cand, "side_effects", []) or []) or "unknown"
        check_support = getattr(cand, "check_support", "unknown") or "unknown"
        reasons = "; ".join(getattr(cand, "reasons", []) or []) or "No match reasons recorded"
        target_names = ", ".join(getattr(cand, "target_names", []) or []) or "not listed"
        default_target = getattr(cand, "default_target", None)
        target_detail = f"; target names: {target_names}"
        if default_target is not None:
            target_detail += f"; default target ID: {default_target}"
        detail = (
            f"{reasons}\nTarget CVEs: {cves}; module CVE refs: {module_cves}; "
            f"version: {version_label}\n"
            f"MSF category: {module_type}; scope: {module_scope}; rank: {module_rank}; "
            f"check: {check_support}; side effects: {side_effects}{target_detail}"
        )
        table.add_row(
            score_text, target_str, cand.module, detail,
        )

    console.print(table)
    console.print(
        "[dim]Scope describes the module: remote targets a network service; local needs an existing session. "
        "The target can still be 127.0.0.1. Category (exploit, auxiliary, etc.) is a separate field.[/dim]"
    )


def print_verdicts_table(verdicts: list) -> None:  # type: ignore[type-arg]
    """Render verification verdicts as a Rich table."""
    STATUS_STYLES = {
        "confirmed_vulnerable": ("✔ confirmed_vulnerable", "bold green"),
        "likely_vulnerable": ("◆ likely_vulnerable", "bold yellow"),
        "inconclusive": ("? inconclusive", "yellow"),
        "uncertain": ("? uncertain", "dim yellow"),
        "not_vulnerable": ("✖ not_vulnerable", "dim"),
    }
    table = Table(
        title="Verification Verdicts",
        show_header=True,
        header_style="bold cyan",
        border_style="dim white",
        row_styles=["", "dim"],
        expand=False,
    )
    table.add_column("Target", style="bold white", no_wrap=True)
    table.add_column("Verdict", no_wrap=True)
    table.add_column("Conf", style="cyan", no_wrap=True)
    table.add_column("Method", style="dim white", no_wrap=True)
    table.add_column("Module", style="bright_white")
    table.add_column("Result detail", ratio=2)

    for v in verdicts:
        cand = v.candidate
        target_str = f"{cand.target_ip}:{cand.port}/{cand.protocol}"
        status_val = v.status.value if hasattr(v.status, "value") else str(v.status)
        label, style = STATUS_STYLES.get(status_val, (status_val, "white"))
        table.add_row(
            target_str,
            Text(label, style=style),
            v.confidence,
            v.method,
            cand.module,
            v.summary or "No verification summary was recorded.",
        )

    console.print(table)
