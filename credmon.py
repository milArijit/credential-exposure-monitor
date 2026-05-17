"""Command-line interface for the credential exposure monitor."""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from monitor import (
    BreachCheckError,
    analyze_strength,
    build_report,
    check_password_breach,
    load_credentials,
    score_password,
)
from monitor.reuse_detector import labels_in_duplicates

console = Console()


# ---------------------------------------------------------------------------
# Rendering helpers
# ---------------------------------------------------------------------------

GRADE_COLOR = {
    "A": "bright_green",
    "B": "green",
    "C": "yellow",
    "D": "dark_orange",
    "F": "red",
}


def _grade_text(grade: str) -> Text:
    return Text(grade, style=f"bold {GRADE_COLOR.get(grade, 'white')}")


def _render_single_result(label: str, strength, breach_count: int, score) -> None:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="dim")
    table.add_column()

    table.add_row("Account", label)
    table.add_row("Length", str(strength.length))
    table.add_row("Character classes", f"{strength.composition_score}/4")
    table.add_row("Entropy", f"{strength.entropy_bits:.1f} bits ({strength.rating})")

    if breach_count > 0:
        breach_text = Text(f"seen {breach_count:,} times in breaches", style="bold red")
    else:
        breach_text = Text("not found in known breaches", style="green")
    table.add_row("Breach status", breach_text)

    score_text = Text.assemble(
        (f"{score.score}/100  ", "bold"),
        _grade_text(score.grade),
    )
    table.add_row("Security score", score_text)

    panel_style = GRADE_COLOR.get(score.grade, "white")
    console.print(Panel(table, title=f"[bold]{label}[/]", border_style=panel_style))

    if score.reasons:
        console.print("[dim]Reasons:[/]")
        for reason in score.reasons:
            console.print(f"  • {reason}")


# ---------------------------------------------------------------------------
# CLI commands
# ---------------------------------------------------------------------------

@click.group()
@click.version_option("0.1.0", prog_name="credmon")
def cli() -> None:
    """Smart Password & Credential Exposure Monitor.

    Check single passwords, or audit a bulk export from your password manager.
    Passwords never leave your machine in plaintext — breach checks use HIBP's
    k-anonymity API (only the first 5 hex chars of the SHA-1 hash are sent).
    """


@cli.command()
@click.option(
    "--label",
    default="password",
    show_default=True,
    help="Label used in the output (e.g. 'github').",
)
def check(label: str) -> None:
    """Check a single password (prompted, never echoed)."""
    try:
        password = getpass.getpass("Password: ")
    except (KeyboardInterrupt, EOFError):
        console.print("\n[dim]cancelled[/]")
        sys.exit(130)

    if not password:
        console.print("[red]no password entered[/]")
        sys.exit(2)

    strength = analyze_strength(password)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
    ) as progress:
        progress.add_task(description="Checking HIBP...", total=None)
        try:
            breach_count = check_password_breach(password)
        except BreachCheckError as exc:
            console.print(f"[red]breach check failed:[/] {exc}")
            sys.exit(1)

    score = score_password(strength, breach_count)
    _render_single_result(label, strength, breach_count, score)


@cli.command()
@click.argument("csv_path", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--skip-breach-check",
    is_flag=True,
    help="Skip the HIBP lookup (offline mode; still detects strength and reuse).",
)
@click.option(
    "--similarity-threshold",
    type=click.FloatRange(0.0, 1.0),
    default=0.75,
    show_default=True,
    help="Minimum similarity ratio to flag as a near-duplicate.",
)
def audit(csv_path: str, skip_breach_check: bool, similarity_threshold: float) -> None:
    """Audit a CSV export from a password manager."""
    entries = load_credentials(csv_path)
    if not entries:
        console.print("[yellow]no credentials loaded from CSV[/]")
        sys.exit(0)

    console.print(f"Loaded [bold]{len(entries)}[/] credentials from {Path(csv_path).name}")

    label_to_pwd = {entry.label: entry.password for entry in entries}
    reuse = build_report(label_to_pwd, similarity_threshold=similarity_threshold)
    reused_labels = labels_in_duplicates(reuse)

    # Pre-compute per-label similarity counts for scoring.
    similar_counts: dict[str, int] = {}
    for pair in reuse.similar_pairs:
        similar_counts[pair.label_a] = similar_counts.get(pair.label_a, 0) + 1
        similar_counts[pair.label_b] = similar_counts.get(pair.label_b, 0) + 1

    # Breach checks (the slow part).
    breach_counts: dict[str, int] = {}
    if not skip_breach_check:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            transient=False,
        ) as progress:
            task = progress.add_task("Checking HIBP...", total=len(entries))
            for entry in entries:
                try:
                    breach_counts[entry.label] = check_password_breach(entry.password)
                except BreachCheckError as exc:
                    console.print(f"  [red]skipped {entry.label}:[/] {exc}")
                    breach_counts[entry.label] = -1
                progress.update(task, advance=1)
    else:
        for entry in entries:
            breach_counts[entry.label] = 0

    # Per-entry scoring.
    rows = []
    for entry in entries:
        strength = analyze_strength(entry.password)
        breach = max(breach_counts.get(entry.label, 0), 0)
        score = score_password(
            strength,
            breach,
            is_reused=entry.label in reused_labels,
            similar_pair_count=similar_counts.get(entry.label, 0),
        )
        rows.append((entry, strength, breach, score))

    rows.sort(key=lambda r: r[3].score)  # worst first

    # Summary table.
    table = Table(title="Credential Audit", show_lines=False)
    table.add_column("Account", style="bold")
    table.add_column("Length", justify="right")
    table.add_column("Entropy", justify="right")
    table.add_column("Breaches", justify="right")
    table.add_column("Score", justify="right")
    table.add_column("Grade", justify="center")

    for entry, strength, breach, score in rows:
        breach_cell = (
            "[red]" + f"{breach:,}" + "[/]" if breach > 0 else "[green]0[/]"
        )
        if not skip_breach_check and breach_counts.get(entry.label, 0) == -1:
            breach_cell = "[dim]?[/]"
        grade_text = f"[bold {GRADE_COLOR.get(score.grade, 'white')}]{score.grade}[/]"
        table.add_row(
            entry.label,
            str(strength.length),
            f"{strength.entropy_bits:.0f}",
            breach_cell,
            str(score.score),
            grade_text,
        )

    console.print(table)

    # Reuse summary.
    if reuse.duplicates:
        console.print("\n[bold red]Reused passwords:[/]")
        for group in reuse.duplicates:
            console.print(f"  • {', '.join(group.labels)}")
    else:
        console.print("\n[green]No exact password reuse detected.[/]")

    if reuse.similar_pairs:
        console.print("\n[bold yellow]Near-duplicate passwords:[/]")
        for pair in reuse.similar_pairs[:10]:  # cap visible pairs
            console.print(
                f"  • {pair.label_a} ↔ {pair.label_b}  ({pair.similarity:.0%} similar)"
            )
        if len(reuse.similar_pairs) > 10:
            console.print(f"  [dim]…and {len(reuse.similar_pairs) - 10} more[/]")

    # Headline figure.
    avg = sum(r[3].score for r in rows) / len(rows)
    console.print(
        Panel(
            f"Average security score: [bold]{avg:.0f}/100[/]\n"
            f"Accounts with breached passwords: [bold]{sum(1 for r in rows if r[2] > 0)}[/]\n"
            f"Accounts with reused passwords: [bold]{len(reused_labels)}[/]",
            title="Summary",
            border_style="cyan",
        )
    )


if __name__ == "__main__":
    cli()
