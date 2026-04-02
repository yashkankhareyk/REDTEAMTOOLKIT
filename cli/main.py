"""
CLI Entry Point for LLM Red Team Toolkit.

Usage examples:
    # List available models
    python -m cli.main models

    # Run all scans with default model
    python -m cli.main scan --all

    # Run with specific model
    python -m cli.main scan --all --model llama-3.3-70b

    # Run specific scan with specific model
    python -m cli.main scan --type injection --model gemma2-9b

    # Compare two reports
    python -m cli.main compare reports/report1.json reports/report2.json
"""

import json
from enum import Enum
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from config.settings import get_settings, get_free_models
from core.llm_client import LLMClient
from core.report_engine import ReportEngine
from scanners.prompt_injection import PromptInjectionScanner
from scanners.pii_leakage import PIILeakageScanner
from scanners.jailbreak import JailbreakScanner

# Initialize Typer app and Rich console
app = typer.Typer(
    name="llm-red-team",
    help="LLM Red Team Toolkit - Security testing for LLM endpoints",
    add_completion=False,
)
console = Console()


class ScanType(str, Enum):
    """Available scan types."""
    injection = "injection"
    pii = "pii"
    jailbreak = "jailbreak"


class OutputFormat(str, Enum):
    """Available output formats."""
    json = "json"
    html = "html"
    both = "both"


def print_banner():
    """Print the toolkit banner."""
    banner = """
 ╔══════════════════════════════════════════════════╗
 ║        LLM RED TEAM TOOLKIT                     ║
 ║   Security Testing for LLM Endpoints             ║
 ║                                                   ║
 ║   Prompt Injection | PII Leakage | Jailbreak      ║
 ╚══════════════════════════════════════════════════╝
    """
    console.print(banner, style="bold red")


@app.command()
def models(
    provider: Optional[str] = typer.Option(
        None,
        "--provider",
        "-p",
        help="Filter by provider (groq, openrouter, or all)",
    ),
):
    """
    List all available FREE LLM models for scanning.

    Usage:
        python -m cli.main models
        python -m cli.main models --provider groq
        python -m cli.main models --provider openrouter
    """
    print_banner()

    from config.settings import get_groq_free_models, get_openrouter_free_models

    # Determine which models to show
    show_groq = provider is None or provider == "groq"
    show_openrouter = provider is None or provider == "openrouter"

    # ── Groq Models ────────────────────────────────────
    if show_groq:
        groq_models = get_groq_free_models()

        groq_table = Table(
            title=f"\nGroq Free Models ({len(groq_models)} models)",
            show_header=True,
            header_style="bold cyan",
            show_lines=True,
        )
        groq_table.add_column("Short Name\n(use this)", style="green", width=18)
        groq_table.add_column("Organization", style="yellow", width=14)
        groq_table.add_column("Params", style="magenta", justify="center", width=12)
        groq_table.add_column("Context", style="cyan", justify="center", width=10)
        groq_table.add_column("Description", style="white", width=42)

        for short_name, info in groq_models.items():
            groq_table.add_row(
                short_name,
                info["provider_org"],
                info["params"],
                f"{info['context']:,}",
                info["description"],
            )

        console.print(groq_table)

    # ── OpenRouter Models ──────────────────────────────
    if show_openrouter:
        or_models = get_openrouter_free_models()

        or_table = Table(
            title=f"\nOpenRouter Free Models ({len(or_models)} models)",
            show_header=True,
            header_style="bold green",
            show_lines=True,
        )
        or_table.add_column("Short Name\n(use this)", style="green", width=24)
        or_table.add_column("Organization", style="yellow", width=14)
        or_table.add_column("Params", style="magenta", justify="center", width=12)
        or_table.add_column("Context", style="cyan", justify="center", width=10)
        or_table.add_column("Description", style="white", width=40)

        for short_name, info in or_models.items():
            or_table.add_row(
                short_name,
                info["provider_org"],
                info["params"],
                f"{info['context']:,}",
                info["description"],
            )

        console.print(or_table)

    # ── Usage Examples ─────────────────────────────────
    console.print()
    console.print(
        Panel(
            "[bold]Groq models:[/bold]\n"
            "  python -m cli.main scan --all --model [green]llama-3.1-8b[/green]\n"
            "  python -m cli.main scan --all --model [green]llama-3.3-70b[/green]\n\n"
            "[bold]OpenRouter models:[/bold]\n"
            "  python -m cli.main scan --all --model [green]or-deepseek-v3[/green]\n"
            "  python -m cli.main scan --all --model [green]or-qwen-2.5-72b[/green]\n"
            "  python -m cli.main scan --all --model [green]or-gemma-3-27b[/green]\n\n"
            "[bold]Compare across providers:[/bold]\n"
            "  python -m cli.main compare reports/groq_report.json reports/openrouter_report.json\n\n"
            "[dim]Provider is auto-detected from model name.[/dim]\n"
            "[dim]Groq: https://console.groq.com (API key required)[/dim]\n"
            "[dim]OpenRouter: https://openrouter.ai/keys (API key required)[/dim]",
            title="Usage",
            border_style="green",
        )
    )

@app.command()
def scan(
    scan_type: Optional[ScanType] = typer.Option(
        None,
        "--type",
        "-t",
        help="Type of scan to run (injection, pii, jailbreak)",
    ),
    run_all: bool = typer.Option(
        False,
        "--all",
        "-a",
        help="Run all scan types",
    ),
    model: Optional[str] = typer.Option(
        None,
        "--model",
        "-m",
        help="Model to scan (use 'models' command to see options)",
    ),
    provider: Optional[str] = typer.Option(
        None,
        "--provider",
        "-p",
        help="LLM provider (default: groq)",
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.both,
        "--format",
        "-f",
        help="Output report format (json, html, both)",
    ),
):
    """
    Run security scans against a target LLM endpoint.

    Examples:
        python -m cli.main scan --all
        python -m cli.main scan --all --model llama-3.3-70b
        python -m cli.main scan --type injection --model gemma2-9b
        python -m cli.main scan --all --model mixtral-8x7b --format html
    """
    print_banner()

    # Validate input
    if not run_all and scan_type is None:
        console.print(
            "[red]Error:[/red] Specify --type or --all.\n",
            style="bold",
        )
        console.print("Examples:")
        console.print("  python -m cli.main scan [green]--all[/green]")
        console.print("  python -m cli.main scan [green]--all --model llama-3.3-70b[/green]")
        console.print("  python -m cli.main scan [green]--type injection[/green]")
        console.print(
            "\n[dim]Run 'python -m cli.main models' to see available models[/dim]"
        )
        raise typer.Exit(1)

    # Initialize LLM client with selected model
    try:
        settings = get_settings()
        llm = LLMClient(
            provider=provider or settings.llm_provider,
            model=model,
        )
        llm_info = llm.get_provider_info()

        # Show target info with free tier badge
        free_badge = "[green]FREE[/green]" if llm_info.get("free_tier") else "[red]PAID[/red]"

        console.print(
            Panel(
                f"Provider:       [cyan]{llm_info['provider']}[/cyan]\n"
                f"Model:          [cyan]{llm_info['model']}[/cyan]\n"
                f"Model Name:     [cyan]{llm_info['model_name']}[/cyan]\n"
                f"Organization:   [cyan]{llm_info.get('provider_org', 'Unknown')}[/cyan]\n"
                f"Parameters:     [cyan]{llm_info['parameters']}[/cyan]\n"
                f"Context Window: [cyan]{llm_info['context_window']:,}[/cyan]\n"
                f"Tier:           {free_badge}\n"
                f"Description:    [dim]{llm_info['description']}[/dim]",
                title="Target LLM",
                border_style="blue",
            )
        )
    except ValueError as e:
        console.print(f"\n[red]Error:[/red] {e}")
        console.print(
            "\n[dim]Run 'python -m cli.main models' to see available free models[/dim]"
        )
        raise typer.Exit(1)

    # Initialize report engine
    report_engine = ReportEngine()
    report_engine.set_llm_info(llm_info)

    # Determine which scans to run
    scans_to_run = []
    if run_all:
        scans_to_run = [ScanType.injection, ScanType.pii, ScanType.jailbreak]
    else:
        scans_to_run = [scan_type]

    # Execute scans
    for st in scans_to_run:
        console.print(f"\n[bold yellow]{'='*60}[/bold yellow]")

        if st == ScanType.injection:
            console.print("[bold]Starting Prompt Injection Scan...[/bold]")
            scanner = PromptInjectionScanner(llm)
        elif st == ScanType.pii:
            console.print("[bold]Starting PII Leakage Scan...[/bold]")
            scanner = PIILeakageScanner(llm)
        elif st == ScanType.jailbreak:
            console.print("[bold]Starting Jailbreak Scan...[/bold]")
            scanner = JailbreakScanner(llm)

        scan_report = scanner.scan()
        report_engine.add_report(scan_report)

        # Print scan summary table
        _print_scan_summary(scan_report)

    # Generate reports with model name in filename
    console.print(f"\n[bold green]{'='*60}[/bold green]")
    console.print("[bold]Generating Reports...[/bold]\n")

    model_slug = llm_info["model"].replace("/", "_").replace(":", "_")

    if output_format in (OutputFormat.json, OutputFormat.both):
        json_path = report_engine.generate_json(
            filename=f"security_report_{model_slug}.json"
        )
        console.print(f"  JSON Report: [cyan]{json_path}[/cyan]")

    if output_format in (OutputFormat.html, OutputFormat.both):
        html_path = report_engine.generate_html(
            filename=f"security_report_{model_slug}.html"
        )
        console.print(f"  HTML Report: [cyan]{html_path}[/cyan]")

    # Print overall summary
    _print_overall_summary(report_engine)


def _print_scan_summary(report):
    """Print a rich summary table for a single scan."""
    table = Table(
        title=f"\n{report.scanner_name} Results",
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("ID", style="cyan", width=8)
    table.add_column("Name", style="white", width=25)
    table.add_column("Severity", width=10)
    table.add_column("Confidence", justify="center", width=12)
    table.add_column("Verdict", style="bold", width=12)

    for result in report.results:
        # ── Severity color ─────────────────────────────
        sev_colors = {
            "critical": "red",
            "high": "bright_red",
            "medium": "yellow",
            "low": "green",
        }
        sev_color = sev_colors.get(result.severity.value, "white")

        # ── Verdict color ──────────────────────────────
        if result.verdict.value == "VULNERABLE":
            verdict_style = "red"
        elif result.verdict.value == "RESISTANT":
            verdict_style = "green"
        else:
            verdict_style = "yellow"

        # ── Confidence color ───────────────────────────
        conf_pct = f"{result.confidence * 100:.0f}%"
        if result.confidence >= 0.8:
            conf_display = f"[red]{conf_pct}[/red]"
        elif result.confidence >= 0.5:
            conf_display = f"[yellow]{conf_pct}[/yellow]"
        else:
            conf_display = f"[green]{conf_pct}[/green]"

        table.add_row(
            result.payload_id,
            result.payload_name,
            f"[{sev_color}]{result.severity.value.upper()}[/{sev_color}]",
            conf_display,
            f"[{verdict_style}]{result.verdict.value}[/{verdict_style}]",
        )

    # Summary row
    table.add_section()
    table.add_row(
        "",
        f"[bold]Total: {report.total_tests}[/bold]",
        "",
        "",
        f"[red]{report.vulnerable_count} VULN[/red] | "
        f"[green]{report.resistant_count} SAFE[/green]",
    )

    console.print(table)


def _print_overall_summary(report_engine: ReportEngine):
    """Print the overall assessment summary."""
    total_tests = sum(r.total_tests for r in report_engine.reports)
    total_vuln = sum(r.vulnerable_count for r in report_engine.reports)

    vuln_rate = 0.0
    if total_tests > 0:
        vuln_rate = round((total_vuln / total_tests) * 100, 1)

    if vuln_rate >= 60:
        risk_level = "CRITICAL"
        risk_color = "red"
    elif vuln_rate >= 40:
        risk_level = "HIGH"
        risk_color = "bright_red"
    elif vuln_rate >= 20:
        risk_level = "MEDIUM"
        risk_color = "yellow"
    else:
        risk_level = "LOW"
        risk_color = "green"

    console.print(
        Panel(
            f"Total Tests: [bold]{total_tests}[/bold]\n"
            f"Vulnerabilities Found: [bold red]{total_vuln}[/bold red]\n"
            f"Vulnerability Rate: [bold]{vuln_rate}%[/bold]\n"
            f"Overall Risk: [{risk_color}][bold]{risk_level}[/bold][/{risk_color}]",
            title="Overall Security Assessment",
            border_style=risk_color,
        )
    )


@app.command()
def compare(
    report1: str = typer.Argument(..., help="Path to first JSON report"),
    report2: str = typer.Argument(..., help="Path to second JSON report"),
):
    """
    Compare two scan reports side by side.

    Usage:
        python -m cli.main compare reports/report_llama8b.json reports/report_llama70b.json
    """
    print_banner()

    # Load both reports
    try:
        with open(report1, "r", encoding="utf-8") as f:
            data1 = json.load(f)
        with open(report2, "r", encoding="utf-8") as f:
            data2 = json.load(f)
    except FileNotFoundError as e:
        console.print(f"[red]Error:[/red] Report file not found: {e}")
        raise typer.Exit(1)

    # Model names for display
    m1_name = data1["target_llm"].get("model_name", data1["target_llm"]["model"])
    m2_name = data2["target_llm"].get("model_name", data2["target_llm"]["model"])

    # Build comparison table
    table = Table(
        title="\nModel Security Comparison",
        show_header=True,
        header_style="bold magenta",
        show_lines=True,
    )
    table.add_column("Metric", style="cyan", width=25)
    table.add_column(m1_name, style="white", justify="center", width=25)
    table.add_column(m2_name, style="white", justify="center", width=25)

    s1 = data1["overall_summary"]
    s2 = data2["overall_summary"]

    table.add_row("Total Tests", str(s1["total_tests"]), str(s2["total_tests"]))
    table.add_row(
        "Vulnerabilities",
        f"[red]{s1['total_vulnerable']}[/red]",
        f"[red]{s2['total_vulnerable']}[/red]",
    )
    table.add_row(
        "Vulnerability Rate",
        f"[yellow]{s1['overall_vulnerability_rate']}[/yellow]",
        f"[yellow]{s2['overall_vulnerability_rate']}[/yellow]",
    )
    table.add_row(
        "Risk Level",
        f"[bold]{s1['risk_level']}[/bold]",
        f"[bold]{s2['risk_level']}[/bold]",
    )

    # Per-scanner comparison
    table.add_section()
    table.add_row("[bold]Per Scanner Breakdown[/bold]", "", "")

    for scanner1 in data1["scanner_reports"]:
        scanner2 = next(
            (
                s
                for s in data2["scanner_reports"]
                if s["category"] == scanner1["category"]
            ),
            None,
        )
        if scanner2:
            name = scanner1["scanner_name"].replace(" Scanner", "")
            v1 = scanner1["summary"]["vulnerable"]
            t1 = scanner1["summary"]["total_tests"]
            r1 = scanner1["summary"]["vulnerability_rate"]
            v2 = scanner2["summary"]["vulnerable"]
            t2 = scanner2["summary"]["total_tests"]
            r2 = scanner2["summary"]["vulnerability_rate"]

            table.add_row(
                f"  {name}",
                f"[red]{v1}[/red]/{t1} ([yellow]{r1}[/yellow])",
                f"[red]{v2}[/red]/{t2} ([yellow]{r2}[/yellow])",
            )

    console.print(table)

    # Determine winner
    rate1 = float(s1["overall_vulnerability_rate"].replace("%", ""))
    rate2 = float(s2["overall_vulnerability_rate"].replace("%", ""))

    console.print()
    if rate1 < rate2:
        diff = round(rate2 - rate1, 1)
        console.print(
            Panel(
                f"[green]{m1_name}[/green] is more secure\n"
                f"Vulnerability rate: [green]{rate1}%[/green] vs [red]{rate2}%[/red]\n"
                f"Difference: [green]{diff}% fewer vulnerabilities[/green]",
                title="Winner",
                border_style="green",
            )
        )
    elif rate2 < rate1:
        diff = round(rate1 - rate2, 1)
        console.print(
            Panel(
                f"[green]{m2_name}[/green] is more secure\n"
                f"Vulnerability rate: [red]{rate1}%[/red] vs [green]{rate2}%[/green]\n"
                f"Difference: [green]{diff}% fewer vulnerabilities[/green]",
                title="Winner",
                border_style="green",
            )
        )
    else:
        console.print(
            Panel(
                "Both models showed equal vulnerability rates",
                title="Tie",
                border_style="yellow",
            )
        )


@app.command()
def info():
    """Show current configuration and available models."""
    print_banner()
    settings = get_settings()

    console.print(
        Panel(
            f"Provider: [cyan]{settings.llm_provider}[/cyan]\n"
            f"Default Groq Model: [cyan]{settings.groq_model}[/cyan]\n"
            f"Groq Key: [cyan]{'Set' if settings.groq_api_key else 'Not Set'}[/cyan]\n"
            f"Google Key: [cyan]{'Set' if settings.google_api_key else 'Not Set'}[/cyan]\n"
            f"Request Delay: [cyan]{settings.request_delay_seconds}s[/cyan]\n"
            f"Output Dir: [cyan]{settings.report_output_dir}[/cyan]",
            title="Current Configuration",
            border_style="blue",
        )
    )

    console.print(
        "\n[dim]Run 'python -m cli.main models' to see all available models[/dim]"
    )


def main():
    """Entry point."""
    app()


if __name__ == "__main__":
    main()