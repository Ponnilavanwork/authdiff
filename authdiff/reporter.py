from typing import List
from rich.console import Console
from rich.table import Table
from authdiff.analyzer import AnalysisResult

console = Console()

VERDICT_STYLES = {
    "HIGH_CONFIDENCE_IDOR": "[bold red]HIGH_CONFIDENCE_IDOR[/bold red]",
    "BROKEN_AUTH_PUBLIC": "[bold red]BROKEN_AUTH_PUBLIC[/bold red]",
    "POTENTIAL_IDOR": "[bold yellow]POTENTIAL_IDOR[/bold yellow]",
    "SAFE_SCOPED_DATA": "[green]SAFE_SCOPED_DATA[/green]",
    "PROTECTED": "[bold green]PROTECTED[/bold green]",
    "INCONCLUSIVE": "[cyan]INCONCLUSIVE[/cyan]",
}

def print_report(results: List[AnalysisResult]) -> None:
    table = Table(title="AuthDiff — Broken Access Control & IDOR Scan Report")
    table.add_column("Method", style="bold")
    table.add_column("Endpoint", overflow="fold")
    table.add_column("Victim", justify="center")
    table.add_column("Attacker", justify="center")
    table.add_column("Unauth", justify="center")
    table.add_column("Similarity", justify="right")
    table.add_column("Verdict")
    table.add_column("Notes")

    for r in results:
        table.add_row(
            r.method,
            r.endpoint,
            str(r.victim_status),
            str(r.attacker_status),
            str(r.unauth_status),
            f"{r.similarity:.2f}",
            VERDICT_STYLES.get(r.verdict, r.verdict),
            r.notes,
        )

    console.print(table)
