import json
from dataclasses import asdict
from pathlib import Path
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
    for col, just in [("Method", "left"), ("Endpoint", "left"), ("Victim", "center"), ("Attacker", "center"), ("Unauth", "center"), ("Similarity", "right"), ("Verdict", "left"), ("Notes", "left")]:
        table.add_column(col, justify=just, overflow="fold" if col == "Endpoint" else "ellipsis")
    for r in results:
        table.add_row(r.method, r.endpoint, str(r.victim_status), str(r.attacker_status), str(r.unauth_status), f"{r.similarity:.2f}", VERDICT_STYLES.get(r.verdict, r.verdict), r.notes)
    console.print(table)

def export_report(results: List[AnalysisResult], output_path: str) -> None:
    out = Path(output_path)
    if out.suffix.lower() == ".md":
        lines = ["# AuthDiff Scan Report\n", "| Method | Endpoint | Victim | Attacker | Unauth | Similarity | Verdict | Notes |", "| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |"]
        for r in results:
            lines.append(f"| {r.method} | `{r.endpoint}` | {r.victim_status} | {r.attacker_status} | {r.unauth_status} | {r.similarity:.2f} | **{r.verdict}** | {r.notes} |")
        out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    else:
        payload = {"total": len(results), "findings": [asdict(r) for r in results]}
        out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    console.print(f"[bold cyan]Report exported to:[/bold cyan] {out}")
