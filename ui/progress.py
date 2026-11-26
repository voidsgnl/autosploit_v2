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
            f"[1/4] Host discovery ({n_targets} target(s))",
            total=None,
            detail="initializing",
        )
        try:
            yield prog, task  # type: ignore[misc]
        finally:
            prog.update(task, description="[1/4] Host discovery", detail="done")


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
    table.add_column("CVEs", style="cve")

    for host in targets:
        hostname_str = f" ({host.hostname})" if getattr(host, "hostname", "") else ""
        host_label = f"{host.ip}{hostname_str}"
        services = getattr(host, "services", None) or list(host.ports.values())
        if not services:
            table.add_row(host_label, "-", Text("(no open services)", style="dim"), "", "-")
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
        expand=False,
    )
    table.add_column("Match score", justify="right", no_wrap=True)
    table.add_column("Target", style="bold white", no_wrap=True)
    table.add_column("Module", style="bright_white")
    table.add_column("CVEs", style="cve")
    table.add_column("Version", style="dim white", no_wrap=True)
    table.add_column("Type", style="cyan", no_wrap=True)
    table.add_column("Check method", style="green", no_wrap=True)
    table.add_column("Prerequisites", style="yellow")

    for cand in candidates:
        score = cand.score
        if score >= 70:
            score_text = Text(f"▲ {score:.1f}", style="score.high")
        elif score >= 40:
            score_text = Text(f"◆ {score:.1f}", style="score.mid")
        else:
            score_text = Text(f"• {score:.1f}", style="score.low")
        target_str = f"{cand.target_ip}:{cand.port}/{cand.protocol}"
        cves = ", ".join(getattr(cand, "matched_cves", None) or getattr(cand, "cves", None) or []) or "-"
        version_status = getattr(cand, "version_status", "unknown")
        version_label = {
            "affected": "affected",
            "outside_range": "outside range",
            "unknown": "unconfirmed",
        }.get(version_status, "unconfirmed")
        module_type = getattr(cand, "module_type", "unknown") or "unknown"
        prerequisites = "; ".join(getattr(cand, "prerequisites", []) or []) or "-"
        check_support = getattr(cand, "check_support", "unknown") or "unknown"
        check_label = {"supported": "explicit", "unsupported": "unsupported", "unknown": "unknown"}.get(check_support, "unknown")
        table.add_row(score_text, target_str, cand.module, cves, version_label, module_type, check_label, prerequisites)

    console.print(table)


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
        )

    console.print(table)