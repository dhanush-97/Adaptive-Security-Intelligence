"""
cli/main.py
───────────
Command-line interface for Phase 1 batch CSV processing.

Usage:
  python -m cli.main run --file requests.csv
  python -m cli.main run --file requests.csv --output ./my_reports
  python -m cli.main run --file requests.csv --no-llm    (rule-only, free, fast)
  python -m cli.main info                                (show config)

Install Rich for coloured terminal output:  pip install rich typer
"""
import asyncio
import logging
import sys
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.panel import Panel
from rich.text import Text
from rich import box

from app.utils.config import get_settings
from app.utils.logging_config import setup_logging
from app.services.csv_reader import load_csv
from app.services.analyzer import analyze_request
from app.services.report_writer import save_batch_report
from app.models.schemas import AnalyzeResponse, RiskLevel

# ── Setup ─────────────────────────────────────────────────────────────────────
setup_logging()
settings = get_settings()
console = Console()
app = typer.Typer(
    name="security-analyzer",
    help="Phase 1: Batch analyze HTTP request/response records from CSV.",
    add_completion=False,
)

# ── Risk level colours (Rich markup) ─────────────────────────────────────────
RISK_COLORS = {
    RiskLevel.CRITICAL: "bold red",
    RiskLevel.HIGH:     "red",
    RiskLevel.MEDIUM:   "yellow",
    RiskLevel.LOW:      "cyan",
    RiskLevel.INFO:     "dim",
}


def _risk_badge(level: RiskLevel) -> Text:
    color = RISK_COLORS.get(level, "white")
    return Text(f"  {level.value.upper()}  ", style=f"{color}")


def _print_result_table(results: list[AnalyzeResponse]) -> None:
    """Print a Rich table of all results to the terminal."""
    tbl = Table(
        title="Analysis Results",
        box=box.ROUNDED,
        show_header=True,
        header_style="bold blue",
        border_style="dim",
    )
    tbl.add_column("#",            width=4,  justify="right")
    tbl.add_column("URL",          width=38, no_wrap=True)
    tbl.add_column("Method",       width=7)
    tbl.add_column("Attack Type",  width=26)
    tbl.add_column("Score",        width=6,  justify="center")
    tbl.add_column("Risk",         width=10)
    tbl.add_column("FP?",          width=5,  justify="center")
    tbl.add_column("LLM?",         width=5,  justify="center")

    for i, r in enumerate(results, 1):
        url_display = r.url if len(r.url) <= 36 else r.url[:33] + "..."
        tbl.add_row(
            str(i),
            url_display,
            r.method,
            r.attack_type.value,
            f"[bold]{r.risk_score}[/bold]",
            _risk_badge(r.risk_level),
            "[green]Y[/green]" if r.is_false_positive else "[red]N[/red]",
            "[cyan]Y[/cyan]" if r.llm_used else "[dim]N[/dim]",
        )

    console.print(tbl)


def _print_high_risk_detail(results: list[AnalyzeResponse]) -> None:
    """Print detailed view for CRITICAL and HIGH items."""
    high = [r for r in results if r.risk_score >= 7]
    if not high:
        return

    console.print(f"\n[bold red]WARNING: {len(high)} HIGH / CRITICAL findings:[/bold red]\n")

    for r in high:
        color = RISK_COLORS.get(r.risk_level, "white")
        header = f"[{color}]> [{r.risk_level.value.upper()}] {r.attack_type.value}  |  Score: {r.risk_score}/10[/{color}]"
        content_lines = [
            f"[dim]URL:[/dim]     {r.url}",
            f"[dim]Reason:[/dim]  {r.reasoning}",
        ]
        if r.matched_patterns:
            content_lines.append(f"[dim]Rules:[/dim]   {', '.join(r.matched_patterns)}")
        if r.waf_rule:
            content_lines.append(
                f"[dim]WAF:[/dim]     {r.waf_rule.match_type} -> [green]{r.waf_rule.pattern[:60]}[/green]"
            )
        if r.remediation:
            content_lines.append(f"[dim]Fix:[/dim]     {r.remediation.fix_recommendation[:100]}...")

        console.print(Panel(
            "\n".join(content_lines),
            title=header,
            border_style=color,
            expand=False,
        ))
        console.print()


# ── Commands ──────────────────────────────────────────────────────────────────

@app.command("run")
def run_batch(
    file: Annotated[Path, typer.Option("--file", "-f", help="Path to CSV or Excel file")],
    output: Annotated[Optional[Path], typer.Option("--output", "-o", help="Override output directory")] = None,
    no_llm: Annotated[bool, typer.Option("--no-llm", help="Disable LLM - rule engine only (fast, free)")] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Show full reasoning for all rows")] = False,
):
    """
    Process a CSV/Excel file of HTTP request/response records.
    Outputs JSON reports to ./reports/<run_id>/.
    """
    console.print(Panel(
        f"[bold blue]Adaptive Security Intelligence - Phase 1[/bold blue]\n"
        f"File: [green]{file}[/green]  |  LLM: {'[dim]disabled[/dim]' if no_llm else '[cyan]Groq ' + settings.GROQ_MODEL + '[/cyan]'}",
        box=box.DOUBLE_EDGE,
        border_style="blue",
    ))

    # Override LLM trigger threshold if --no-llm
    original_trigger = settings.LLM_TRIGGER_SCORE
    if no_llm:
        settings.LLM_TRIGGER_SCORE = 999  # effectively disable LLM

    if output:
        settings.OUTPUT_DIR = str(output)

    # ── Load rows ──────────────────────────────────────────────────────────
    try:
        rows = list(load_csv(file))
    except (FileNotFoundError, ValueError) as e:
        console.print(f"[bold red]Error loading file:[/bold red] {e}")
        raise typer.Exit(code=1)

    valid_rows   = [(n, r) for n, r, e in rows if r is not None]
    skipped_rows = [(n, e) for n, r, e in rows if r is None]

    if skipped_rows:
        console.print(f"[yellow]WARNING: Skipped {len(skipped_rows)} invalid rows:[/yellow]")
        for row_num, err in skipped_rows[:5]:  # show first 5
            console.print(f"  Row {row_num}: {err}")
        if len(skipped_rows) > 5:
            console.print(f"  ... and {len(skipped_rows) - 5} more")

    if not valid_rows:
        console.print("[red]No valid rows to process. Exiting.[/red]")
        raise typer.Exit(code=1)

    console.print(f"\n[dim]Processing {len(valid_rows)} rows...[/dim]\n")

    # ── Analyze with progress bar ──────────────────────────────────────────
    results: list[AnalyzeResponse] = []
    errors = len(skipped_rows)

    async def _run():
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("Analyzing rows...", total=len(valid_rows))

            for row_num, req in valid_rows:
                progress.update(task, description=f"Row {row_num}: {req.url[:40]}...")
                try:
                    result = await analyze_request(req)
                    results.append(result)
                except Exception as e:
                    logging.getLogger(__name__).warning(f"Row {row_num} failed: {e}")
                    errors += 1
                finally:
                    progress.advance(task)

    asyncio.run(_run())

    # ── Restore settings ───────────────────────────────────────────────────
    settings.LLM_TRIGGER_SCORE = original_trigger

    # ── Print results ──────────────────────────────────────────────────────
    _print_result_table(results)
    _print_high_risk_detail(results)

    # ── Save report ────────────────────────────────────────────────────────
    report_dir = save_batch_report(results, errors)

    # ── Final summary ──────────────────────────────────────────────────────
    critical = sum(1 for r in results if r.risk_level == RiskLevel.CRITICAL)
    high     = sum(1 for r in results if r.risk_level == RiskLevel.HIGH)
    llm_used = sum(1 for r in results if r.llm_used)

    console.print(Panel(
        f"[bold green]OK: Analysis complete[/bold green]\n\n"
        f"  Total rows:     [bold]{len(valid_rows)}[/bold]\n"
        f"  Processed:      [bold green]{len(results)}[/bold green]\n"
        f"  Errors:         [bold red]{errors}[/bold red]\n"
        f"  Critical:       [bold red]{critical}[/bold red]\n"
        f"  High:           [red]{high}[/red]\n"
        f"  LLM calls made: [cyan]{llm_used}[/cyan]\n\n"
        f"  Reports saved -> [green]{report_dir}/[/green]\n"
        f"    summary.json   results.json   high_risk.json",
        box=box.ROUNDED,
        border_style="green",
    ))


@app.command("info")
def info():
    """Show current configuration."""
    console.print(Panel(
        f"[bold]GROQ_MODEL:[/bold]         {settings.GROQ_MODEL}\n"
        f"[bold]LLM_TRIGGER_SCORE:[/bold]  {settings.LLM_TRIGGER_SCORE}\n"
        f"[bold]OUTPUT_DIR:[/bold]         {settings.OUTPUT_DIR}\n"
        f"[bold]HOST:PORT:[/bold]          {settings.HOST}:{settings.PORT}\n"
        f"[bold]DEBUG:[/bold]              {settings.DEBUG}\n"
        f"[bold]GROQ_API_KEY:[/bold]       {'SET' if settings.GROQ_API_KEY != 'not-set' else '[red]NOT SET[/red]'}",
        title="Configuration",
        border_style="blue",
    ))


if __name__ == "__main__":
    app()
